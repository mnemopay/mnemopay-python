"""
MnemoPay Audit Chain -- event-stream + tree-Merkle root audit chain.

Optimized for Article 12 compliance bundles, signed exports, and event-level signatures.
Byte-compatible with ``@mnemopay/sdk``'s ``audit-chain.ts``: a bundle built by
either runtime verifies in the other.

Bundle formats
--------------
* **v2** (default): RFC 6962-style Merkle tree -- leaf hash
  ``SHA-256(0x00 || canonical(event))``, node hash ``SHA-256(0x01 || left || right)``
  over raw 32-byte digests, unbalanced last subtree promoted (never paired with
  itself). Carries ``event_count``, ``first_sequence``, ``last_sequence`` and an
  optional Ed25519 bundle signature (``did:mp`` key) over
  :func:`bundle_signing_payload` -- root, count, first/last sequence, ``built_at``.
  ``meta`` is NOT signed, so an anchor reference can be attached after sealing.
* **v1** (legacy, <= 1.3.3): hex-string concatenation, odd leaf duplicated, no
  counters, no signature. Still verifies, reported as ``format: "legacy-v1"``
  with a warning.

An unsigned bundle (either format) only proves internal consistency: anyone who
can edit the file can rewrite, drop, append or truncate events and recompute the
root. Pass ``require_signatures=True`` and ``trusted_signers`` to get
tamper-evidence against whoever holds the file. Ed25519 needs the optional
``cryptography`` package (``pip install "mnemopay[crypto]"``).
"""

from __future__ import annotations

import base64
import copy
import math
import hashlib
import json
import os
import re
import uuid
from decimal import Decimal
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

# ─── Types ──────────────────────────────────────────────────────────────────


@dataclass
class ChainEvent:
    id: str
    sequence: int
    occurred_at: str
    kind: str
    payload: Dict[str, Any]
    parent_id: Optional[str] = None
    signature: Optional[str] = None


@dataclass
class ChainBundle:
    version: int
    built_at: str
    meta: Dict[str, Any]
    events: List[ChainEvent]
    merkle_root: str
    # v2 only (None on legacy v1 bundles)
    event_count: Optional[int] = None
    first_sequence: Optional[int] = None
    last_sequence: Optional[int] = None
    # {"alg": "Ed25519", "did": ..., "public_key": <SPKI-DER hex>, "value": <base64>}
    signature: Optional[Dict[str, str]] = None


#: A ``did:mp`` Ed25519 key: {"did", "private_key" (PKCS#8-DER hex), "public_key" (SPKI-DER hex)}.
#: Same material as ``mintDid()`` in the TypeScript SDK (``privateKey`` / ``publicKey`` there).
SigningKey = Mapping[str, str]


# ─── Canonicalization & Hash ────────────────────────────────────────────────


_JS_SIMPLE_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _js_string(value: str) -> str:
    """Serialize a str exactly as JavaScript's JSON.stringify does.

    Python's json.dumps escapes every non-ASCII character by default, while
    JSON.stringify emits them literally and escapes only quotes, backslashes,
    control characters below U+0020 and lone surrogates. A bundle only verifies
    across runtimes when both sides hash the same bytes.
    """
    out = ['"']
    for ch in value:
        o = ord(ch)
        esc = _JS_SIMPLE_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif o < 0x20 or 0xD800 <= o <= 0xDFFF:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _js_number(value: Union[int, float]) -> str:
    """Serialize a number exactly as JavaScript's Number#toString does."""
    x = float(value)
    if x != x or x in (float("inf"), float("-inf")):
        return "null"  # JSON.stringify(NaN) and JSON.stringify(Infinity)
    if x == 0:
        return "0"  # also -0
    sign = "-" if x < 0 else ""
    sign_bit, digit_tuple, exp = Decimal(repr(abs(x))).as_tuple()
    digits = "".join(str(d) for d in digit_tuple).rstrip("0") or "0"
    k = len(digits)
    # value = 0.DIGITS * 10**n, per the ECMAScript Number::toString algorithm
    n = len(digit_tuple) + exp
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    e_str = ("+" if e >= 0 else "-") + str(abs(e))
    if k == 1:
        return sign + digits + "e" + e_str
    return sign + digits[0] + "." + digits[1:] + "e" + e_str


def _utf16_sort_key(k: str) -> bytes:
    return k.encode("utf-16-be", "surrogatepass")


def canonicalize(value: Any) -> str:
    """Canonical serialization (alphabetical keys, no whitespace).

    Byte-for-byte compatible with the TypeScript SDK's canonicalize(), which
    uses JSON.stringify for scalars. Strings and numbers are therefore
    formatted the way JavaScript formats them, not the way Python does.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _js_number(value)
    if isinstance(value, str):
        return _js_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(x) for x in value) + "]"
    if isinstance(value, dict):
        # JS sorts object keys by UTF-16 code unit, Python by code point; they
        # differ for astral characters vs U+E000-U+FFFF. Match JS.
        keys = sorted(value.keys(), key=_utf16_sort_key)
        return (
            "{"
            + ",".join(
                _js_string(k) + ":" + canonicalize(value[k])
                for k in keys
            )
            + "}"
        )
    if isinstance(value, datetime):
        # TS dates serialize as ISO strings (e.g. YYYY-MM-DDTHH:mm:ss.sssZ)
        s = value.astimezone(timezone.utc).isoformat()
        if s.endswith("+00:00"):
            s = s[:-6] + "Z"
        # Match standard TS 3-digit millisecond resolution
        if "." in s:
            parts = s.split(".")
            tail = parts[1]
            z = "Z" if tail.endswith("Z") else ""
            num_tail = tail.rstrip("Z")
            if len(num_tail) > 3:
                num_tail = num_tail[:3]
            s = parts[0] + "." + num_tail + z
        return canonicalize(s)
    # Support dataclasses
    if hasattr(value, "__dataclass_fields__"):
        d = {k: v for k, v in value.__dict__.items() if v is not None}
        return canonicalize(d)
    return json.dumps(value, separators=(",", ":"))


def sha256_hex(input_data: str | bytes) -> str:
    if isinstance(input_data, str):
        data = input_data.encode("utf-8")
    else:
        data = input_data
    return hashlib.sha256(data).hexdigest()


# ─── RFC 6962 Merkle tree (v2) ──────────────────────────────────────────────


def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _mth(leaves: Sequence[bytes], lo: int, hi: int) -> bytes:
    """RFC 6962 section 2.1 MTH over pre-hashed leaves[lo:hi] (hi > lo)."""
    n = hi - lo
    if n == 1:
        return leaves[lo]
    k = 1
    while k * 2 < n:
        k *= 2
    return _node_hash(_mth(leaves, lo, lo + k), _mth(leaves, lo + k, hi))


def rfc6962_merkle_root(leaf_inputs: Sequence[bytes]) -> str:
    """RFC 6962 Merkle Tree Hash of raw leaf inputs, hex. Empty -> "" (bundle convention)."""
    if not leaf_inputs:
        return ""
    leaves = [_leaf_hash(d) for d in leaf_inputs]
    return _mth(leaves, 0, len(leaves)).hex()


def _v2_root(events: Sequence[ChainEvent]) -> str:
    return rfc6962_merkle_root([canonicalize(e).encode("utf-8") for e in events])


def _legacy_v1_root(events: Sequence[ChainEvent]) -> str:
    if not events:
        return ""
    layer = [sha256_hex(canonicalize(e)) for e in events]
    while len(layer) > 1:
        next_layer = []
        for i in range(0, len(layer), 2):
            a = layer[i]
            b = layer[i + 1] if i + 1 < len(layer) else a
            next_layer.append(sha256_hex(a + b))
        layer = next_layer
    return layer[0]


# ─── Ed25519 / did:mp ───────────────────────────────────────────────────────

_DID_RE = re.compile(r"^did:mp:[0-9a-f]{32}$")


def _crypto():  # type: ignore[no-untyped-def]
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as err:  # pragma: no cover - exercised only without the extra
        raise ImportError(
            'Ed25519 bundle signing needs the "cryptography" package: pip install "mnemopay[crypto]"'
        ) from err
    return serialization, ed25519


def _did_for_public_key(public_key_hex: str) -> str:
    return "did:mp:" + hashlib.sha256(bytes.fromhex(public_key_hex)).digest()[:16].hex()


def public_key_matches_did(did: str, public_key_hex: str) -> bool:
    """True when the SPKI-DER hex key self-certifies the ``did:mp`` identifier."""
    try:
        return bool(_DID_RE.match(did)) and _did_for_public_key(public_key_hex) == did
    except (ValueError, TypeError):
        return False


def mint_signing_key() -> Dict[str, str]:
    """Mint a ``did:mp`` Ed25519 key (same format as ``mintDid()`` in the TS SDK). Never log it."""
    serialization, ed25519 = _crypto()
    priv = ed25519.Ed25519PrivateKey.generate()
    private_hex = priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).hex()
    public_hex = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ).hex()
    return {"did": _did_for_public_key(public_hex), "private_key": private_hex, "public_key": public_hex}


def _sign(key: SigningKey, payload: str) -> str:
    serialization, _ = _crypto()
    if not public_key_matches_did(key["did"], key["public_key"]):
        raise ValueError("signing key: public_key does not self-certify did")
    priv = serialization.load_der_private_key(bytes.fromhex(key["private_key"]), password=None)
    return base64.b64encode(priv.sign(payload.encode("utf-8"))).decode("ascii")  # type: ignore[union-attr,call-arg]


def _verify(did: Any, signature_b64: Any, payload: str, public_key_hex: Any) -> bool:
    """Ed25519 verify + did self-certification. Any malformed input -> False."""
    if not isinstance(did, str) or not isinstance(public_key_hex, str) or not isinstance(signature_b64, str):
        return False
    if not public_key_matches_did(did, public_key_hex):
        return False
    serialization, ed25519 = _crypto()  # ImportError handled by verify_bundle
    try:
        pub = serialization.load_der_public_key(bytes.fromhex(public_key_hex))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            return False
        pub.verify(base64.b64decode(signature_b64, validate=True), payload.encode("utf-8"))
        return True
    except Exception:
        return False


def ed25519_event_signer(key: SigningKey) -> Callable[[str], str]:
    """Per-event signer for ``AuditChain(signer=...)``, backed by a ``did:mp`` key."""
    return lambda payload: _sign(key, payload)


def ed25519_event_verifier(key: Mapping[str, str]) -> Callable[[ChainEvent], bool]:
    """Per-event verifier: checks ``signature`` against canonical(event without signature)."""

    def _check(ev: ChainEvent) -> bool:
        if not ev.signature:
            return False
        unsigned = ChainEvent(
            id=ev.id, sequence=ev.sequence, occurred_at=ev.occurred_at,
            kind=ev.kind, payload=ev.payload, parent_id=ev.parent_id,
        )
        return _verify(key["did"], ev.signature, canonicalize(unsigned), key["public_key"])

    return _check


def bundle_signing_payload(bundle: ChainBundle) -> str:
    """Exact string (UTF-8) an Ed25519 bundle signature covers. Identical to the TS SDK."""
    return canonicalize(
        {
            "type": "mnemopay.audit-chain.bundle",
            "version": 2,
            "merkle_root": bundle.merkle_root,
            "event_count": bundle.event_count,
            "first_sequence": bundle.first_sequence,
            "last_sequence": bundle.last_sequence,
            "built_at": bundle.built_at,
        }
    )


def sign_bundle(bundle: ChainBundle, key: SigningKey) -> ChainBundle:
    """Return a copy of a v2 bundle carrying an Ed25519 signature by ``key``."""
    if bundle.version != 2:
        raise ValueError("sign_bundle: only v2 bundles can be signed")
    unsigned = ChainBundle(
        version=2, built_at=bundle.built_at, meta=bundle.meta, events=list(bundle.events),
        merkle_root=bundle.merkle_root, event_count=bundle.event_count,
        first_sequence=bundle.first_sequence, last_sequence=bundle.last_sequence,
    )
    unsigned.signature = {
        "alg": "Ed25519",
        "did": key["did"],
        "public_key": key["public_key"],
        "value": _sign(key, bundle_signing_payload(unsigned)),
    }
    return unsigned


# ─── (de)serialisation ──────────────────────────────────────────────────────


def _event_to_dict(e: ChainEvent) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "id": e.id,
        "sequence": e.sequence,
        "occurred_at": e.occurred_at,
        "kind": e.kind,
        "payload": e.payload,
    }
    if e.parent_id:
        d["parent_id"] = e.parent_id
    if e.signature:
        d["signature"] = e.signature
    return d


def bundle_to_dict(bundle: ChainBundle) -> Dict[str, Any]:
    """JSON-ready dict in the same shape the TS SDK writes."""
    d: Dict[str, Any] = {
        "version": bundle.version,
        "built_at": bundle.built_at,
        "meta": bundle.meta,
        "events": [_event_to_dict(e) for e in bundle.events],
        "merkle_root": bundle.merkle_root,
    }
    if bundle.version == 2:
        d["event_count"] = bundle.event_count
        d["first_sequence"] = bundle.first_sequence
        d["last_sequence"] = bundle.last_sequence
        if bundle.signature is not None:
            d["signature"] = dict(bundle.signature)
    return d


def bundle_from_dict(d: Mapping[str, Any]) -> ChainBundle:
    """Parse a bundle dict (e.g. ``json.load`` of a TS- or Python-written bundle)."""
    return ChainBundle(
        version=d.get("version"),  # type: ignore[arg-type]
        built_at=d.get("built_at", ""),
        meta=d.get("meta") or {},
        events=[ChainEvent(**e) for e in d["events"]],
        merkle_root=d["merkle_root"],
        event_count=d.get("event_count"),
        first_sequence=d.get("first_sequence"),
        last_sequence=d.get("last_sequence"),
        signature=d.get("signature"),
    )


# ─── AuditChain ─────────────────────────────────────────────────────────────


class AuditChain:
    """Chained JSONL and in-memory event-log audit chain using Merkle root calculation."""

    def __init__(
        self,
        signer: Optional[Callable[[str], str]] = None,
        sequence_start: int = 0,
        path: Optional[str] = None,
        signing_key: Optional[SigningKey] = None,
    ) -> None:
        self._events: List[ChainEvent] = []
        self._leaf_hashes: List[bytes] = []
        self.signer = signer
        self.signing_key = signing_key
        self.next_sequence = sequence_start
        self.path = path

        if self.path:
            # Best effort directory creation
            dir_name = os.path.dirname(self.path)
            if dir_name:
                try:
                    os.makedirs(dir_name, exist_ok=True)
                except Exception as err:
                    print(
                        f"[mnemopay/governance/audit_chain] mkdir failed for {self.path}: {err}"
                    )

    def emit(
        self,
        kind: str,
        payload: Dict[str, Any],
        parent_id: Optional[str] = None,
    ) -> ChainEvent:
        # Deep-copy the payload so later mutation of the caller's object cannot
        # change the record (or desync it from the cached leaf hash).
        draft = ChainEvent(
            id=str(uuid.uuid4()),
            sequence=self.next_sequence,
            occurred_at=_now_iso(),
            kind=kind,
            payload=copy.deepcopy(payload),
            parent_id=parent_id,
        )

        if self.signer:
            # The signer sees the canonical event WITHOUT a signature field.
            draft.signature = self.signer(canonicalize(draft))
        leaf = _leaf_hash(canonicalize(draft).encode("utf-8"))

        # Consume the sequence only once signing succeeded: a throwing signer
        # used to leave a gap that made every later bundle fail verification.
        self.next_sequence += 1
        self._leaf_hashes.append(leaf)
        self._events.append(draft)

        if self.path:
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(_event_to_dict(draft), separators=(",", ":")) + "\n")
            except Exception as err:
                print(
                    f"[mnemopay/governance/audit_chain] disk append failed: {err}"
                )

        return draft

    def events(self) -> List[ChainEvent]:
        return self._events.copy()

    def roll_merkle_root(self) -> str:
        """Roll the v2 (RFC 6962-style) Merkle root over all emitted events."""
        if not self._events:
            return ""
        return _mth(self._leaf_hashes, 0, len(self._leaf_hashes)).hex()

    def to_bundle(self, meta: Optional[Dict[str, Any]] = None) -> ChainBundle:
        events = self._events.copy()
        bundle = ChainBundle(
            version=2,
            built_at=_now_iso(),
            meta=meta or {},
            events=events,
            merkle_root=self.roll_merkle_root(),
            event_count=len(events),
            first_sequence=events[0].sequence if events else None,
            last_sequence=events[-1].sequence if events else None,
        )
        return sign_bundle(bundle, self.signing_key) if self.signing_key else bundle

    def roll_and_export(
        self, path_out: str, meta: Optional[Dict[str, Any]] = None
    ) -> ChainBundle:
        bundle = self.to_bundle(meta)
        dir_name = os.path.dirname(path_out)
        if dir_name:
            try:
                os.makedirs(dir_name, exist_ok=True)
            except Exception:
                pass
        try:
            with open(path_out, "w", encoding="utf-8") as f:
                json.dump(bundle_to_dict(bundle), f, indent=2)
        except Exception as err:
            print(f"[mnemopay/governance/audit_chain] export failed: {err}")
        return bundle


def _now_iso() -> str:
    """ISO-8601 UTC with millisecond precision, like JS ``new Date().toISOString()``."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ─── Verification ──────────────────────────────────────────────────────────

WARN_UNSIGNED = (
    "UNSIGNED: no bundle-level signature. ok:true proves internal consistency only -- anyone who can edit "
    "this file can change, drop, append or truncate events and recompute merkle_root. Sign with "
    "AuditChain(signing_key=...) and verify with require_signatures=True."
)
WARN_LEGACY = (
    "LEGACY v1 bundle (weaker guarantees): no signature, no event count, odd-leaf-duplicating Merkle tree "
    "without leaf/node domain separation. Re-export with a current SDK for a v2 bundle."
)
WARN_UNPINNED = (
    "Signer not pinned: the signature is valid for the key embedded in the bundle, which anyone can replace. "
    "Pass trusted_signers to prove WHO signed."
)
WARN_UNANCHORED = (
    "Signed bundles prove what the signer sealed at built_at, not that it is the latest or complete history; "
    "anchor the root externally for that."
)


def _fail(reason: str, warnings: List[str], fmt: Optional[str] = None, index: Optional[int] = None) -> Dict[str, Any]:
    r: Dict[str, Any] = {"ok": False, "reason": reason}
    if index is not None:
        r["index"] = index
    if fmt:
        r["format"] = fmt
    r["warnings"] = warnings
    return r


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and abs(x) <= 2**53 - 1


def verify_bundle(
    bundle: Union[ChainBundle, Mapping[str, Any]],
    verify_event_signature_fn: Optional[Callable[[ChainEvent], bool]] = None,
    *,
    require_signatures: bool = False,
    trusted_signers: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Verify an external chain bundle (a ``ChainBundle`` or a parsed JSON dict).

    1. Check the format version (unknown -> fail closed).
    2. Check sequences are contiguous (and, for v2, match the declared counters).
    3. Recompute the Merkle root (v2: RFC 6962; v1: legacy algorithm).
    4. Verify the Ed25519 bundle signature (v2) and pin the signer if asked.
    5. Optionally re-verify each per-event signature.

    ``ok: True`` always comes with ``format``, ``signed`` and ``warnings`` saying
    what it does NOT prove. ``require_signatures`` defaults to False for
    back-compat; with it, unsigned bundles (including every v1 bundle) fail, and
    when ``verify_event_signature_fn`` is given every event must be signed.
    ``trusted_signers`` entries are ``did:mp:`` DIDs or SPKI-DER hex public keys;
    passing it (even ``[]``) implies ``require_signatures=True``. A signed bundle
    that cannot be checked because ``cryptography`` is missing fails with
    ``crypto_unavailable``.
    """
    warnings: List[str] = []
    if isinstance(bundle, Mapping):
        evs = bundle.get("events")
        if not isinstance(evs, list) or not all(isinstance(e, Mapping) for e in evs):
            return _fail("malformed_bundle", warnings)
        try:
            bundle = bundle_from_dict(bundle)
        except (KeyError, TypeError, AttributeError):
            return _fail("malformed_bundle", warnings)
    if not isinstance(bundle, ChainBundle) or not isinstance(bundle.events, list) or not isinstance(bundle.merkle_root, str):
        return _fail("malformed_bundle", warnings)
    if isinstance(bundle.version, bool) or bundle.version not in (1, 2):
        return _fail("unsupported_version", warnings)
    fmt = "v2" if bundle.version == 2 else "legacy-v1"
    events = bundle.events

    for i, ev in enumerate(events):
        if not _is_int(ev.sequence) or (i > 0 and ev.sequence != events[0].sequence + i):
            return _fail("sequence_not_contiguous", warnings, fmt, i)

    signed = False
    signer: Optional[str] = None
    # Pinning a signer only makes sense if a signature is required; otherwise an
    # attacker strips it (or relabels the bundle v1) and the pin is never checked.
    require_signatures = bool(require_signatures) or trusted_signers is not None

    if bundle.version == 2:
        first = events[0].sequence if events else None
        last = events[-1].sequence if events else None
        if (
            not _is_int(bundle.event_count)
            or bundle.event_count != len(events)
            or bundle.first_sequence != first
            or bundle.last_sequence != last
        ):
            return _fail("count_mismatch", warnings, fmt)
        if _v2_root(events) != bundle.merkle_root:
            return _fail("root_mismatch", warnings, fmt)

        sig = bundle.signature
        if sig is not None:
            if not isinstance(sig, Mapping) or sig.get("alg") != "Ed25519":
                return _fail("bad_bundle_signature", warnings, fmt)
            try:
                sig_ok = _verify(sig.get("did"), sig.get("value"), bundle_signing_payload(bundle), sig.get("public_key"))
            except ImportError:
                # A signed bundle we cannot check is not a pass.
                return _fail("crypto_unavailable", warnings, fmt)
            if not sig_ok:
                return _fail("bad_bundle_signature", warnings, fmt)
            if trusted_signers is not None:
                pk = str(sig["public_key"]).lower()
                if not any(t == sig["did"] or t.lower() == pk for t in trusted_signers):
                    return _fail("untrusted_signer", warnings, fmt)
            else:
                warnings.append(WARN_UNPINNED)
            signed = True
            signer = sig["did"]
            warnings.append(WARN_UNANCHORED)
        elif require_signatures:
            return _fail("missing_bundle_signature", warnings, fmt)
        else:
            warnings.append(WARN_UNSIGNED)
    else:
        if _legacy_v1_root(events) != bundle.merkle_root:
            return _fail("root_mismatch", [WARN_LEGACY], fmt)
        if require_signatures:
            return _fail("missing_bundle_signature", [WARN_LEGACY], fmt)
        warnings.extend([WARN_LEGACY, WARN_UNSIGNED])

    if verify_event_signature_fn:
        unsigned_events = 0
        for idx, ev in enumerate(events):
            if not ev.signature:
                if require_signatures:
                    return _fail("missing_event_signature", warnings, fmt, idx)
                unsigned_events += 1
                continue
            if not verify_event_signature_fn(ev):
                return _fail("bad_event_signature", warnings, fmt, idx)
        if unsigned_events:
            warnings.append(
                f"{unsigned_events} event(s) carry no per-event signature and were not signature-checked; "
                "pass require_signatures=True to reject them."
            )

    result: Dict[str, Any] = {"ok": True, "format": fmt, "signed": signed}
    if signer:
        result["signer"] = signer
    result["warnings"] = warnings
    return result

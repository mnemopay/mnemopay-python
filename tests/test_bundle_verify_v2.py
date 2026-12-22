"""Regression tests for the 2026-12-22 review, finding #5 (bundle verification)
and G10 (ActionLedger guards), ported from @mnemopay/sdk.

Every ``test_repro_*`` reproduces a probe that passed (wrongly) on 1.3.3.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from mnemopay.governance.audit_chain import (
    AuditChain,
    ChainEvent,
    bundle_from_dict,
    bundle_signing_payload,
    bundle_to_dict,
    canonicalize,
    ed25519_event_signer,
    ed25519_event_verifier,
    mint_signing_key,
    rfc6962_merkle_root,
    sign_bundle,
    verify_bundle,
)
from mnemopay.governance.action_ledger import ActionLedger, ActionUpdate, BeginActionInput

FIXTURES = Path(__file__).parent / "fixtures" / "audit_chain_v2"


def _legacy_root(events: list) -> str:
    h = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()  # noqa: E731
    if not events:
        return ""
    layer = [h(canonicalize(e)) for e in events]
    while len(layer) > 1:
        layer = [h(layer[i] + (layer[i + 1] if i + 1 < len(layer) else layer[i])) for i in range(0, len(layer), 2)]
    return layer[0]


def _v2_root(events: list) -> str:
    return rfc6962_merkle_root([canonicalize(e).encode("utf-8") for e in events])


def _legacy_dict(events: list) -> dict:
    return {"version": 1, "built_at": "2026-12-22T00:00:00.000Z", "meta": {}, "events": events, "merkle_root": _legacy_root(events)}


def _events_as_dicts(chain: AuditChain) -> list:
    return json.loads(json.dumps(bundle_to_dict(chain.to_bundle())["events"]))


# ─── signature strip ────────────────────────────────────────────────────────


def test_repro_legacy_signature_strip_fails_under_require_signatures():
    key = mint_signing_key()
    chain = AuditChain(signer=ed25519_event_signer(key))
    chain.emit("payment", {"amount": 10})
    chain.emit("payment", {"amount": 20})
    events = _events_as_dicts(chain)
    events[1]["payload"] = {"amount": 20000}
    del events[1]["signature"]
    forged = _legacy_dict(events)
    verifier = ed25519_event_verifier(key)

    lax = verify_bundle(forged, verifier)
    assert lax["ok"] is True  # back-compat default ...
    joined = " ".join(lax["warnings"]).lower()
    assert "unsigned" in joined and "legacy" in joined  # ... but loudly qualified

    strict = verify_bundle(forged, verifier, require_signatures=True)
    assert strict["ok"] is False


def test_repro_v2_signature_strip_and_reroot_fails():
    key = mint_signing_key()
    chain = AuditChain(signing_key=key)
    chain.emit("payment", {"amount": 10})
    chain.emit("payment", {"amount": 20})
    sealed = bundle_to_dict(chain.to_bundle())
    assert verify_bundle(sealed, require_signatures=True, trusted_signers=[key["did"]])["ok"] is True

    forged = copy.deepcopy(sealed)
    forged["events"][1]["payload"] = {"amount": 20000}
    forged["merkle_root"] = _v2_root(forged["events"])
    del forged["signature"]
    r = verify_bundle(forged, require_signatures=True, trusted_signers=[key["did"]])
    assert r == {**r, "ok": False, "reason": "missing_bundle_signature"}


def test_v2_edit_and_reroot_keeping_signature_fails():
    key = mint_signing_key()
    chain = AuditChain(signing_key=key)
    chain.emit("payment", {"amount": 10})
    forged = bundle_to_dict(chain.to_bundle())
    forged["events"][0]["payload"] = {"amount": 99}
    forged["merkle_root"] = _v2_root(forged["events"])
    r = verify_bundle(forged)
    assert r["ok"] is False and r["reason"] == "bad_bundle_signature"


def test_v2_resigned_by_attacker_fails_when_pinned():
    key, attacker = mint_signing_key(), mint_signing_key()
    chain = AuditChain(signing_key=key)
    chain.emit("payment", {"amount": 10})
    forged = bundle_to_dict(chain.to_bundle())
    forged["events"][0]["payload"] = {"amount": 99}
    forged["merkle_root"] = _v2_root(forged["events"])
    del forged["signature"]
    resigned = bundle_to_dict(sign_bundle(bundle_from_dict(forged), attacker))
    unpinned = verify_bundle(resigned, require_signatures=True)
    assert unpinned["ok"] is True and "not pinned" in " ".join(unpinned["warnings"]).lower()
    pinned = verify_bundle(resigned, require_signatures=True, trusted_signers=[key["did"]])
    assert pinned["ok"] is False and pinned["reason"] == "untrusted_signer"


def test_require_signatures_rejects_unsigned_event():
    key = mint_signing_key()
    chain = AuditChain(signer=ed25519_event_signer(key), signing_key=key)
    chain.emit("a", {"v": 1})
    chain.emit("b", {"v": 2})
    d = bundle_to_dict(chain.to_bundle())
    del d["events"][0]["signature"]
    d["merkle_root"] = _v2_root(d["events"])
    d.pop("signature")
    resigned = sign_bundle(bundle_from_dict(d), key)
    r = verify_bundle(resigned, ed25519_event_verifier(key), require_signatures=True, trusted_signers=[key["did"]])
    assert r["ok"] is False and r["reason"] == "missing_event_signature" and r["index"] == 0


def test_legacy_never_satisfies_require_signatures():
    chain = AuditChain()
    chain.emit("a", {"v": 1})
    r = verify_bundle(_legacy_dict(_events_as_dicts(chain)), require_signatures=True)
    assert r["ok"] is False and r["reason"] == "missing_bundle_signature"


# ─── duplicated tail ────────────────────────────────────────────────────────


def test_repro_legacy_duplicated_tail_fails_sequence_check():
    chain = AuditChain()
    for i in range(3):
        chain.emit("e", {"v": i})
    events = _events_as_dicts(chain)
    original = _legacy_dict(events)
    dup = dict(original, events=events + [events[2]])
    assert _legacy_root(dup["events"]) == original["merkle_root"]  # the attack
    assert verify_bundle(original)["ok"] is True
    r = verify_bundle(dup)
    assert r["ok"] is False and r["reason"] == "sequence_not_contiguous"


def test_v2_root_has_no_odd_leaf_duplication():
    leaves = [b"a", b"b", b"c"]
    assert rfc6962_merkle_root(leaves) != rfc6962_merkle_root(leaves + [b"c"])


def test_v2_duplicated_tail_with_fixed_counters_fails():
    chain = AuditChain()
    for i in range(3):
        chain.emit("e", {"v": i})
    d = bundle_to_dict(chain.to_bundle())
    d["events"].append(copy.deepcopy(d["events"][2]))
    d.update(event_count=4, last_sequence=3, merkle_root=_v2_root(d["events"]))
    r = verify_bundle(d)
    assert r["ok"] is False and r["reason"] == "sequence_not_contiguous"


# ─── truncation ─────────────────────────────────────────────────────────────


def test_repro_signed_truncation_detected():
    key = mint_signing_key()
    chain = AuditChain(signing_key=key)
    for i in range(3):
        chain.emit("e", {"v": i})
    t1 = bundle_to_dict(chain.to_bundle())
    t1["events"] = t1["events"][:2]
    t1["merkle_root"] = _v2_root(t1["events"])
    r1 = verify_bundle(t1)
    assert r1["ok"] is False and r1["reason"] == "count_mismatch"
    t2 = dict(t1, event_count=2, last_sequence=1)
    r2 = verify_bundle(t2)
    assert r2["ok"] is False and r2["reason"] == "bad_bundle_signature"


def test_signing_payload_commits_to_counters():
    key = mint_signing_key()
    chain = AuditChain(signing_key=key, sequence_start=7)
    chain.emit("a", {})
    chain.emit("b", {})
    b = chain.to_bundle()
    assert json.loads(bundle_signing_payload(b)) == {
        "type": "mnemopay.audit-chain.bundle",
        "version": 2,
        "merkle_root": b.merkle_root,
        "event_count": 2,
        "first_sequence": 7,
        "last_sequence": 8,
        "built_at": b.built_at,
    }


def test_unsigned_v2_warns_truncation_undetectable():
    chain = AuditChain()
    chain.emit("a", {})
    r = verify_bundle(chain.to_bundle())
    assert r["ok"] is True and r["format"] == "v2" and r["signed"] is False
    assert "truncat" in " ".join(r["warnings"]).lower()


# ─── RFC 6962 known-answer vectors (Certificate Transparency test suite) ────

_CT_LEAVES = [bytes.fromhex(h) for h in ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]]
_CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


@pytest.mark.parametrize("n", range(1, 9))
def test_rfc6962_known_answers(n):
    assert rfc6962_merkle_root(_CT_LEAVES[:n]) == _CT_ROOTS[n - 1]


# ─── compatibility ──────────────────────────────────────────────────────────


def test_unknown_version_fails_closed():
    r = verify_bundle({"version": 3, "built_at": "", "meta": {}, "events": [], "merkle_root": ""})
    assert r["ok"] is False and r["reason"] == "unsupported_version"


def test_legacy_v1_bundle_still_verifies_with_warning():
    chain = AuditChain()
    chain.emit("a", {"v": 1})
    chain.emit("b", {"v": 2})
    chain.emit("c", {"v": 3})
    r = verify_bundle(_legacy_dict(_events_as_dicts(chain)))
    assert r["ok"] is True and r["format"] == "legacy-v1"
    assert "legacy" in " ".join(r["warnings"]).lower()


def test_signed_bundle_json_roundtrip_and_meta_edit():
    key = mint_signing_key()
    chain = AuditChain(signing_key=key)
    chain.emit("a", {"note": "café", "n": 1.5e-7})
    d = json.loads(json.dumps(bundle_to_dict(chain.to_bundle())))
    d["meta"]["anchor"] = {"chain": "x", "txHash": "y", "rootCommitment": d["merkle_root"]}
    r = verify_bundle(d, require_signatures=True, trusted_signers=[key["public_key"]])
    assert r["ok"] is True and r["signed"] is True and r["signer"] == key["did"]


# ─── cross-runtime fixtures ─────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["ts-signed.json", "py-signed.json"])
def test_cross_runtime_fixture_verifies(name):
    fx = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    key = fx["key"]
    r = verify_bundle(
        fx["bundle"],
        ed25519_event_verifier(key),
        require_signatures=True,
        trusted_signers=[key["did"]],
    )
    assert r == {"ok": True, "format": "v2", "signed": True, "signer": key["did"], "warnings": r["warnings"]}
    assert fx["bundle"]["merkle_root"] == fx["expected_merkle_root"]


@pytest.mark.parametrize("name", ["ts-signed.json", "py-signed.json"])
def test_cross_runtime_fixture_tamper_fails(name):
    fx = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    b = fx["bundle"]
    b["events"][0]["payload"]["tampered"] = True
    b["merkle_root"] = _v2_root(b["events"])
    r = verify_bundle(b, require_signatures=True, trusted_signers=[fx["key"]["did"]])
    assert r["ok"] is False and r["reason"] == "bad_bundle_signature"


# ─── G10 ActionLedger ───────────────────────────────────────────────────────


def test_repro_ledger_rejects_nan_and_negative_cost():
    ledger = ActionLedger()
    rec = ledger.begin(BeginActionInput(agent_id="a", intent="x"))
    ledger.update(rec.id, ActionUpdate(cost_usd=1.0))
    for bad in (float("nan"), -100.0, float("inf")):
        with pytest.raises(ValueError, match="cost_usd"):
            ledger.update(rec.id, ActionUpdate(cost_usd=bad))
    assert ledger.get(rec.id).cost_usd == 1.0


def test_repro_ledger_terminal_state_guard():
    ledger = ActionLedger()
    rec = ledger.begin(BeginActionInput(agent_id="a", intent="x"))
    ledger.complete(rec.id, "done")
    before = len(ledger.events())
    for op in (lambda: ledger.fail(rec.id, "late"), lambda: ledger.complete(rec.id),
               lambda: ledger.mark_executing(rec.id), lambda: ledger.update(rec.id, ActionUpdate(cost_usd=1.0))):
        with pytest.raises(ValueError, match="terminal"):
            op()
    assert ledger.get(rec.id).status == "completed"
    assert len(ledger.events()) == before


def test_ledger_rollback_once_after_complete():
    ledger = ActionLedger()
    a = ledger.begin(BeginActionInput(agent_id="a", intent="x"))
    ledger.complete(a.id)
    assert ledger.roll_back(a.id, "undone").status == "rolled_back"
    with pytest.raises(ValueError, match="terminal"):
        ledger.roll_back(a.id)
    b = ledger.begin(BeginActionInput(agent_id="a", intent="y"))
    ledger.block(b.id, "policy")
    with pytest.raises(ValueError, match="terminal"):
        ledger.roll_back(b.id)

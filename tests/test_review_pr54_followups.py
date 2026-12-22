"""Regression tests for the independent review of mnemopay-sdk PR #54 / this PR (#7).

Item numbers match the review. Each test failed on 27a26f3 before the fix.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone

import pytest

import mnemopay.governance.audit_chain as ac
from mnemopay.governance.audit_chain import (
    AuditChain,
    bundle_to_dict,
    canonicalize,
    mint_signing_key,
    rfc6962_merkle_root,
    verify_bundle,
)
from mnemopay.governance.action_ledger import ActionLedger, ActionUpdate, BeginActionInput


def _v2_root(events):
    return rfc6962_merkle_root([canonicalize(ac.ChainEvent(**e)).encode("utf-8") for e in events])


def _legacy_root(events):
    return ac._legacy_v1_root([ac.ChainEvent(**e) for e in events])


def _signed():
    k = mint_signing_key()
    c = AuditChain(signing_key=k)
    for u in (10, 20, 30):
        c.emit("pay", {"usd": u})
    return k, json.loads(json.dumps(bundle_to_dict(c.to_bundle({"tenant": "acme"}))))


# ─── item 1 (BLOCKER) ───────────────────────────────────────────────────────


def test_repro_trusted_signers_only_rejects_stripped_signature():
    k, s = _signed()
    a = copy.deepcopy(s)
    a["events"][2]["payload"]["usd"] = 30000
    del a["signature"]
    a["merkle_root"] = _v2_root(a["events"])
    r = verify_bundle(a, trusted_signers=[k["did"]])
    assert r["ok"] is False and r["reason"] == "missing_bundle_signature"


def test_repro_trusted_signers_only_rejects_v1_relabel():
    k, s = _signed()
    b = copy.deepcopy(s)
    b["events"][2]["payload"]["usd"] = 30000
    b["version"] = 1
    for x in ("event_count", "first_sequence", "last_sequence", "signature"):
        b.pop(x)
    b["merkle_root"] = _legacy_root(b["events"])
    r = verify_bundle(b, trusted_signers=[k["did"]])
    assert r["ok"] is False and r["reason"] == "missing_bundle_signature"


def test_repro_signature_null_with_trusted_signers():
    k, s = _signed()
    n = copy.deepcopy(s)
    n["events"][2]["payload"]["usd"] = 30000
    n["merkle_root"] = _v2_root(n["events"])
    n["signature"] = None
    assert verify_bundle(n, trusted_signers=[k["did"]])["ok"] is False


def test_control_signed_bundle_passes_with_trusted_signers_only():
    k, s = _signed()
    assert verify_bundle(s, trusted_signers=[k["did"]])["ok"] is True


# ─── item 2 ─────────────────────────────────────────────────────────────────


def test_repro_throwing_signer_does_not_burn_a_sequence():
    n = {"i": 0}

    def signer(_p):
        n["i"] += 1
        if n["i"] == 2:
            raise RuntimeError("HSM timeout")
        return f"sig{n['i']}"

    c = AuditChain(signer=signer)
    c.emit("a", {})
    with pytest.raises(RuntimeError):
        c.emit("b", {})
    c.emit("c", {})
    assert [e.sequence for e in c.events()] == [0, 1]
    assert verify_bundle(json.loads(json.dumps(bundle_to_dict(c.to_bundle()))))["ok"] is True


# ─── item 6 ─────────────────────────────────────────────────────────────────


def test_repro_keys_sort_by_utf16_code_units_like_js():
    # JS sorts by UTF-16 code unit: U+1F600 (D83D DE00) < U+E000 < U+FFFF.
    assert canonicalize({"￿": 1, "\U0001F600": 2, "": 3}) == '{"\U0001F600":2,"":3,"￿":1}'


# ─── item 8 ─────────────────────────────────────────────────────────────────


def test_repro_signed_bundle_without_cryptography_fails_closed(monkeypatch):
    k, s = _signed()

    def missing():
        raise ImportError("no cryptography")

    monkeypatch.setattr(ac, "_crypto", missing)
    r = verify_bundle(s, trusted_signers=[k["did"]])
    assert r["ok"] is False and r["reason"] == "crypto_unavailable"


# ─── item 9 ─────────────────────────────────────────────────────────────────


def test_repro_payload_mutation_after_emit_does_not_change_record():
    c = AuditChain()
    p = {"usd": 1, "nested": {"x": 1}}
    c.emit("x", p)
    p["usd"] = 999
    p["nested"]["x"] = 2
    assert c.events()[0].payload == {"usd": 1, "nested": {"x": 1}}
    assert verify_bundle(json.loads(json.dumps(bundle_to_dict(c.to_bundle()))))["ok"] is True


def test_datetime_payload_still_hashes_like_its_iso_string():
    c = AuditChain()
    c.emit("x", {"at": datetime(2026, 1, 1, tzinfo=timezone.utc)})
    assert verify_bundle(c.to_bundle())["ok"] is True


# ─── item 4 / 10 (ledger) ───────────────────────────────────────────────────


def test_repro_ledger_state_unchanged_when_emit_fails():
    state = {"fail": False}

    def signer(_p):
        if state["fail"]:
            raise RuntimeError("signer down")
        return "s"

    ledger = ActionLedger(AuditChain(signer=signer))
    a = ledger.begin(BeginActionInput(agent_id="x", intent="pay"))
    state["fail"] = True
    with pytest.raises(RuntimeError):
        ledger.complete(a.id, "done")
    assert ledger.get(a.id).status == "planned" and ledger.get(a.id).ended_at is None
    with pytest.raises(RuntimeError):
        ledger.update(a.id, ActionUpdate(cost_usd=1.0))
    assert ledger.get(a.id).cost_usd == 0.0
    with pytest.raises(RuntimeError):
        ledger.begin(BeginActionInput(agent_id="x", intent="other"))
    assert len(ledger.list()) == 1
    state["fail"] = False
    assert ledger.complete(a.id, "done").status == "completed"


def test_repro_resolve_approval_refused_on_terminal():
    ledger = ActionLedger()
    b = ledger.begin(BeginActionInput(agent_id="x", intent="p"))
    ledger.await_approval(b.id, "ap1")
    ledger.block(b.id, "no")
    with pytest.raises(ValueError, match="terminal"):
        ledger.resolve_approval(b.id, "ap1", "approved", "mallory")
    assert ledger.get(b.id).approvals[0].status == "pending"


def test_repro_running_cost_overflow_refused():
    ledger = ActionLedger()
    c = ledger.begin(BeginActionInput(agent_id="x", intent="p"))
    ledger.update(c.id, ActionUpdate(cost_usd=1e308))
    with pytest.raises(ValueError, match="cost_usd"):
        ledger.update(c.id, ActionUpdate(cost_usd=1e308))
    assert ledger.get(c.id).cost_usd == 1e308


# ─── malformed input never raises ───────────────────────────────────────────


@pytest.mark.parametrize("events", [[None], [{"id": "x"}], "notalist", [42]])
def test_malformed_events_return_malformed_bundle(events):
    _, s = _signed()
    r = verify_bundle({**s, "events": events})
    assert r["ok"] is False and r["reason"] == "malformed_bundle"


def test_missing_merkle_root_is_malformed():
    _, s = _signed()
    s.pop("merkle_root")
    assert verify_bundle(s)["reason"] == "malformed_bundle"

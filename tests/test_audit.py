import pytest
from pydantic import ValidationError

from jabfy_guard import AuditRecord, audit_record, command_digest, evaluate


def inputs(params=None):
    pin = {"type": "string", "required": False}
    command = {"correlation_id": "request-7", "home_id": "home", "device_id": "pad",
               "action": "set_value", "params": params or {"code": "4821-secret-pin"}}
    context = {"home_id": "home", "actor_id": "alice", "roles": ["resident"], "mode": "normal",
               "observed_at": 100.0, "devices": {"pad": {"domain": "switch", "actions": {
                   "set_value": {"parameters": {"code": pin}}}}}}
    policies = {"version": "v3", "rules": [{"id": "pad", "effect": "allow", "home_id": "home",
                "roles": ["resident"], "devices": ["pad"], "actions": ["set_value"]}]}
    return command, context, policies


def test_record_is_complete_for_allow():
    command, context, policies = inputs()
    decision = evaluate(command, context, policies, now=101.0)
    record = audit_record(command, decision, evaluated_at=101.0)
    assert isinstance(record, AuditRecord)
    assert record.model_dump() == {
        "correlation_id": "request-7", "status": "allow", "code": "ALLOWED",
        "reason": decision.reason, "risk": "medium", "policy_version": "v3",
        "policy_ids": ["pad"], "home_id": "home", "device_id": "pad", "action": "set_value",
        "command_digest": command_digest(command), "evaluated_at": 101.0,
    }
    assert len(record.command_digest) == 64


def test_record_is_kept_for_refusals():
    command, context, policies = inputs()
    policies["rules"] = []
    record = audit_record(command, evaluate(command, context, policies, now=101.0), evaluated_at=101.0)
    assert (record.status, record.code, record.policy_version) == ("deny", "NO_MATCHING_POLICY", "v3")
    assert record.command_digest == command_digest(command)


def test_invalid_command_is_recorded_without_its_content():
    command = {"correlation_id": "x", "approved": True}
    decision = evaluate(command, inputs()[1], inputs()[2], now=101.0)
    record = audit_record(command, decision, evaluated_at=101.0)
    assert (record.code, record.command_digest, record.correlation_id) == ("INVALID_COMMAND", None, None)


def test_digest_is_stable_and_bound_to_the_command():
    command = inputs()[0]
    reordered = dict(reversed(list(command.items())))
    assert command_digest(command) == command_digest(reordered)
    assert command_digest(command) != command_digest(inputs({"code": "other"})[0])
    assert command_digest(command) != command_digest(dict(command, correlation_id="request-8"))


def test_record_contains_no_parameter_value():
    command, context, policies = inputs()
    record = audit_record(command, evaluate(command, context, policies, now=101.0), evaluated_at=101.0)
    assert "4821" not in record.model_dump_json()


@pytest.mark.parametrize("decision,evaluated_at", [({"status": "allow"}, 1.0), (None, 1.0)])
def test_unusable_audit_input_fails(decision, evaluated_at):
    with pytest.raises((ValidationError, TypeError)):
        audit_record(inputs()[0], decision, evaluated_at=evaluated_at)


@pytest.mark.parametrize("evaluated_at", [float("nan"), -1.0, "now"])
def test_invalid_audit_clock_fails(evaluated_at):
    command, context, policies = inputs()
    with pytest.raises(ValidationError):
        audit_record(command, evaluate(command, context, policies, now=101.0), evaluated_at=evaluated_at)

import pytest

from jabfy_guard import audit_record, command_digest, dispatch_if_allowed, evaluate

COMMAND = {"correlation_id": "request-9", "home_id": "h", "device_id": "door", "action": "unlock"}


def decision(confirmation=None, require=True, command=COMMAND, now=110.0, action="unlock"):
    context = {"home_id": "h", "actor_id": "server", "roles": ["resident"], "mode": "normal",
               "simulation": True, "observed_at": now,
               "devices": {"door": {"domain": "lock", "actions": {action: {}}}}}
    if confirmation is not None:
        context["confirmation"] = confirmation
    return evaluate(command, context,
                    {"version": "v1", "rules": [{"id": "door", "effect": "allow", "home_id": "h",
                     "roles": ["resident"], "devices": ["door"], "actions": [action],
                     "allow_sensitive_simulation": True, "require_confirmation": require}]},
                    now=now)


def confirmation(**changes):
    return {"correlation_id": "request-9", "command_digest": command_digest(COMMAND),
            "confirmed_at": 100.0, "max_age_seconds": 30.0} | changes


def test_critical_action_without_confirmation_needs_one():
    result = decision()
    assert (result.status, result.code) == ("confirm", "CONFIRMATION_REQUIRED")
    assert not result.allowed
    assert (result.correlation_id, result.risk, result.policy_ids) == ("request-9", "high", ["door"])


def test_matching_fresh_confirmation_allows():
    result = decision(confirmation())
    assert (result.status, result.code) == ("allow", "ALLOWED")


@pytest.mark.parametrize("changes", [
    {"confirmed_at": 79.0},
    {"confirmed_at": 111.0},
    {"correlation_id": "request-10"},
    {"command_digest": command_digest(dict(COMMAND, device_id="garage"))},
    {"command_digest": command_digest(dict(COMMAND, correlation_id="request-10"))},
])
def test_stale_or_foreign_confirmation_is_refused(changes):
    result = decision(confirmation(**changes))
    assert (result.status, result.code) == ("deny", "INVALID_CONFIRMATION")


@pytest.mark.parametrize("bad", [{"correlation_id": "request-9"}, {**confirmation(), "approved": True},
                                 {**confirmation(), "confirmed_at": float("nan")}, "yes", True])
def test_malformed_confirmation_fails_closed(bad):
    assert decision(bad).code == "INVALID_CONTEXT"


def test_command_cannot_carry_its_own_confirmation():
    assert decision(command=dict(COMMAND, confirmation=confirmation())).code == "INVALID_COMMAND"


def test_confirmation_never_bypasses_other_checks():
    blocked = decision(confirmation(), command=dict(COMMAND, action="stop_process"), action="stop_process")
    assert blocked.code == "SENSITIVE_ACTION_BLOCKED"


def test_policies_without_confirmation_are_unchanged():
    assert decision(require=False).code == "ALLOWED"


def test_confirm_status_is_not_dispatched_but_is_audited():
    result = decision()
    called = []
    assert dispatch_if_allowed(result, lambda: called.append(1)) is None
    assert called == []
    record = audit_record(COMMAND, result, evaluated_at=110.0)
    assert (record.status, record.code) == ("confirm", "CONFIRMATION_REQUIRED")

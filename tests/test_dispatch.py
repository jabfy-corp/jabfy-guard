from copy import deepcopy
from types import SimpleNamespace

import pytest

from jabfy_guard import dispatch_if_allowed, evaluate


def base():
    parameter = {"type": "integer", "minimum": 0, "maximum": 100}
    command = dict(correlation_id="request-1", home_id="home", device_id="lamp",
                   action="set_brightness", params={"brightness": 50})
    context = dict(home_id="home", actor_id="alice", roles=["resident"], mode="normal",
                   observed_at=100.0, devices={"lamp": {"domain": "light", "actions": {
                       "set_brightness": {"parameters": {"brightness": parameter}}}}},
                   recent_counts={"light": 0})
    policies = dict(version="v1", rules=[dict(id="light", effect="allow", home_id="home",
                    roles=["resident"], devices=["lamp"], actions=["set_brightness"],
                    parameters={"brightness": deepcopy(parameter)}, max_per_minute=3)])
    return [command, context, policies]


def mutate(index, **changes):
    def apply(inputs):
        inputs[index].update(changes)
    return apply


def deny_rule(inputs):
    inputs[2]["rules"].append(dict(inputs[2]["rules"][0], id="deny", effect="deny"))


def unlock(inputs):
    inputs[0].update(action="unlock", params={})
    inputs[1]["devices"]["lamp"] = {"domain": "lock", "actions": {"unlock": {}}}
    inputs[2]["rules"][0].update(actions=["unlock"], parameters={})


def tight_rule(inputs):
    inputs[2]["rules"][0]["parameters"] = {"brightness": {"type": "integer", "maximum": 10}}


REFUSALS = {
    "INVALID_COMMAND": mutate(0, approved=True),
    "INVALID_CONTEXT": mutate(1, mode="unknown"),
    "HOME_MISMATCH": mutate(0, home_id="other"),
    "STALE_CONTEXT": mutate(1, observed_at=0.0),
    "RESTRICTED_MODE": mutate(1, mode="restricted"),
    "FORTRESS_MODE": mutate(1, mode="fortress"),
    "UNKNOWN_DEVICE": mutate(0, device_id="ghost"),
    "UNSUPPORTED_ACTION": mutate(0, action="unlock"),
    "INVALID_PARAMETERS": mutate(0, params={"brightness": 500}),
    "EXPLICIT_DENY": deny_rule,
    "SENSITIVE_ACTION_BLOCKED": unlock,
    "NO_MATCHING_POLICY": mutate(1, roles=["guest"]),
    "POLICY_CONSTRAINT": tight_rule,
    "MISSING_RATE_CONTEXT": mutate(1, recent_counts={}),
    "RATE_LIMIT": mutate(1, recent_counts={"light": 3}),
}


class FakeSender:
    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return "sent"


@pytest.mark.parametrize("code", sorted(REFUSALS))
def test_refusal_never_dispatches(code):
    inputs = base()
    REFUSALS[code](inputs)
    decision = evaluate(*inputs, now=101.0)
    assert decision.code == code
    send = FakeSender()
    assert dispatch_if_allowed(decision, send) is None
    assert send.calls == 0


def test_allow_dispatches_once():
    send = FakeSender()
    assert dispatch_if_allowed(evaluate(*base(), now=101.0), send) == "sent"
    assert send.calls == 1


@pytest.mark.parametrize("forged", [{"status": "allow"}, SimpleNamespace(status="allow", allowed=True),
                                    "allow", True, None])
def test_forged_allow_never_dispatches(forged):
    send = FakeSender()
    assert dispatch_if_allowed(forged, send) is None
    assert send.calls == 0

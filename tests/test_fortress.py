import pytest

from jabfy_guard import FORTRESS_ACTIONS, evaluate, should_enter_fortress


def decision(action, domain, mode="fortress", simulation=False):
    return evaluate(
        {"correlation_id": "r", "home_id": "h", "device_id": "d", "action": action},
        {"home_id": "h", "actor_id": "server", "roles": ["resident"], "mode": mode,
         "simulation": simulation, "observed_at": 100.0,
         "devices": {"d": {"domain": domain, "actions": {action: {}}}}},
        {"version": "v1", "rules": [{"id": "p", "effect": "allow", "home_id": "h",
         "roles": ["resident"], "devices": ["d"], "actions": [action],
         "allow_sensitive_simulation": simulation}]}, now=100.0,
    )


@pytest.mark.parametrize("denials,expected", [(0, False), (4, False), (5, True), (12, True)])
def test_trigger_switches_at_threshold(denials, expected):
    assert should_enter_fortress(denials, threshold=5) is expected


@pytest.mark.parametrize("denials,threshold", [(-1, 5), (True, 5), (2.0, 5), (None, 5), ("3", 5),
                                               (0, 0), (0, -2), (0, True)])
def test_trigger_fails_safe_on_unusable_signals(denials, threshold):
    assert should_enter_fortress(denials, threshold=threshold) is True


def test_unlock_is_refused_and_lock_passes_in_fortress():
    assert decision("unlock", "lock", simulation=True).code == "FORTRESS_MODE"
    assert decision("lock", "lock", simulation=True).allowed


@pytest.mark.parametrize("action,domain", [("turn_on", "light"), ("open", "cover"), ("disarm", "alarm")])
def test_only_safe_actions_pass_in_fortress(action, domain):
    assert decision(action, domain, mode="normal", simulation=True).allowed
    assert decision(action, domain, simulation=True).code == "FORTRESS_MODE"


def test_fortress_actions_still_need_every_other_check():
    assert decision("turn_off", "light").allowed
    assert decision("lock", "lock").code == "SENSITIVE_ACTION_BLOCKED"
    assert FORTRESS_ACTIONS == frozenset({"turn_off", "lock"})


@pytest.mark.parametrize("action", sorted(FORTRESS_ACTIONS))
def test_alarm_cannot_be_turned_off_in_fortress(action):
    assert decision(action, "alarm", mode="normal", simulation=True).allowed
    assert decision(action, "alarm", simulation=True).code == "FORTRESS_MODE"


def test_restricted_mode_still_blocks_safe_actions():
    assert decision("turn_off", "light", mode="restricted").code == "RESTRICTED_MODE"

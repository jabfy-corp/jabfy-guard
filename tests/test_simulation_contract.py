import pytest

from jabfy_guard import evaluate


def decision(simulation=False, permission=False, action="unlock", params=None, parameters=None):
    return evaluate(
        {"correlation_id": "r", "home_id": "h", "device_id": "d", "action": action, "params": params or {}},
        {"home_id": "h", "actor_id": "server", "roles": ["resident"], "mode": "normal",
         "simulation": simulation, "observed_at": 100.0,
         "devices": {"d": {"domain": "lock" if action == "unlock" else "light",
                            "actions": {action: {"parameters": parameters or {}}}}}},
        {"version": "v1", "rules": [{"id": "p", "effect": "allow", "home_id": "h",
         "roles": ["resident"], "devices": ["d"], "actions": [action],
         "allow_sensitive_simulation": permission}]}, now=100.0,
    )


@pytest.mark.parametrize("simulation,permission,allowed", [(False, False, False),
    (False, True, False), (True, False, False), (True, True, True)])
def test_sensitive_permission_is_only_for_trusted_simulation(simulation, permission, allowed):
    result = decision(simulation, permission)
    assert result.allowed is allowed
    assert result.code == ("ALLOWED" if allowed else "SENSITIVE_ACTION_BLOCKED")


@pytest.mark.parametrize("color,allowed,code", [({"r": 10, "g": 20, "b": 30}, True, "ALLOWED"),
    ({"r": True, "g": 20, "b": 30}, False, "INVALID_PARAMETERS"),
    ({"r": 256, "g": 20, "b": 30}, False, "INVALID_PARAMETERS"),
    ({"r": 1, "g": 2}, False, "INVALID_PARAMETERS"),
    ({"r": 1, "g": 2, "b": 3, "extra": 0}, False, "INVALID_PARAMETERS"),
    ({"r": float("nan"), "g": 2, "b": 3}, False, None)])
def test_rgb_strict_contract(color, allowed, code):
    parameters = {"color": {"type": "object", "properties": {
        key: {"type": "integer", "minimum": 0, "maximum": 255} for key in "rgb"
    }}}
    result = decision(action="set_color", params={"color": color}, parameters=parameters)
    assert result.allowed is allowed
    if code:
        assert result.code == code


def test_unknown_critical_action_cannot_be_enabled_for_simulation():
    result = decision(True, True, action="unknown")
    assert not result.allowed
    assert result.code == "SENSITIVE_ACTION_BLOCKED"

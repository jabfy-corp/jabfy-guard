"""Fortress Mode: only actions that make the home safer may still be authorized."""

FORTRESS_ACTIONS = frozenset({"turn_off", "lock"})
# Turning off an alarm lowers protection, so its domain gets no Fortress exception.
FORTRESS_BLOCKED_DOMAINS = frozenset({"alarm"})


def fortress_permits(action: str, domain: str) -> bool:
    return action in FORTRESS_ACTIONS and domain not in FORTRESS_BLOCKED_DOMAINS


def should_enter_fortress(recent_denials: int, *, threshold: int = 5) -> bool:
    """Stateless trigger: the caller supplies trusted counts; unusable signals enter Fortress."""
    if type(recent_denials) is not int or type(threshold) is not int:
        return True
    if recent_denials < 0 or threshold <= 0:
        return True
    return recent_denials >= threshold

"""Single gate a caller can use so that only an allow decision reaches its sender."""

from typing import Callable, TypeVar

from .models import Decision

T = TypeVar("T")


def dispatch_if_allowed(decision: Decision, send: Callable[[], T]) -> T | None:
    if type(decision) is not Decision or decision.status != "allow":
        return None
    return send()

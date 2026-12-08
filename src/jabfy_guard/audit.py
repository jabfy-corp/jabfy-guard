"""Redacted decision record for the caller's audit journal; the Guard keeps no journal."""

import hashlib
import json

from pydantic import Field, FiniteFloat, ValidationError

from .models import Command, Decision, Model, Risk, Status


class AuditRecord(Model):
    correlation_id: str | None
    status: Status
    code: str
    reason: str
    risk: Risk | None
    policy_version: str | None
    policy_ids: list[str]
    home_id: str | None
    device_id: str | None
    action: str | None
    command_digest: str | None
    evaluated_at: FiniteFloat = Field(ge=0)


def command_digest(command: Command | dict) -> str:
    """SHA-256 of the canonical command, including parameters that the record omits."""
    command = Command.model_validate(command.model_dump() if isinstance(command, Command) else command)
    canonical = json.dumps(command.model_dump(mode="json"), sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def audit_record(command: Command | dict, decision: Decision, *, evaluated_at: float) -> AuditRecord:
    if type(decision) is not Decision:
        raise TypeError("A Guard Decision is required")
    try:
        command = Command.model_validate(
            command.model_dump() if isinstance(command, Command) else command)
        target = {"home_id": command.home_id, "device_id": command.device_id,
                  "action": command.action, "command_digest": command_digest(command)}
    except (ValidationError, ValueError, TypeError):
        target = {"home_id": None, "device_id": None, "action": None, "command_digest": None}
    return AuditRecord(correlation_id=decision.correlation_id, status=decision.status,
                       code=decision.code, reason=decision.reason, risk=decision.risk,
                       policy_version=decision.policy_version, policy_ids=list(decision.policy_ids),
                       evaluated_at=evaluated_at, **target)

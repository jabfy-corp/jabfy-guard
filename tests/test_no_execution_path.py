import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from jabfy_guard import Command, Decision, evaluate

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "jabfy_guard"
ALLOWED_IMPORTS = {"hashlib", "json", "math", "pathlib", "typing", "pydantic"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "open", "getattr", "setattr"}


def modules():
    return sorted(PACKAGE.glob("*.py"))


@pytest.mark.parametrize("path", modules(), ids=lambda path: path.name)
def test_package_imports_nothing_that_can_execute(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS


@pytest.mark.parametrize("path", modules(), ids=lambda path: path.name)
def test_package_has_no_dynamic_code_execution(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    calls = {node.func.id for node in ast.walk(tree)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not calls & FORBIDDEN_CALLS


def test_ai_command_contract_has_no_authority_field():
    assert set(Command.model_fields) == {"correlation_id", "home_id", "device_id", "action", "params"}


def test_decision_is_inert_frozen_data():
    decision = evaluate({"correlation_id": "r", "home_id": "h", "device_id": "d", "action": "read"},
                        {"home_id": "h", "actor_id": "a", "roles": ["r"], "mode": "normal",
                         "observed_at": 1.0, "devices": {}}, {"version": "v", "rules": []}, now=1.0)
    assert not any(callable(value) for value in decision.model_dump().values())
    with pytest.raises(ValidationError):
        decision.status = "allow"
    assert not decision.allowed
    assert isinstance(decision, Decision)

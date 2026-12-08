import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "assigned-secret": re.compile(
        r"""(?i)\w*(?:password|passwd|secret|api_?key|token)\s*[:=]\s*["'][^"'\s$]{12,}["']"""
    ),
}


def find_secrets(text: str) -> list[str]:
    return [name for name, pattern in PATTERNS.items() if pattern.search(text)]


def is_env_file(name: str) -> bool:
    return name.startswith(".env") or name.endswith(".env")


def tracked_files() -> list[Path]:
    output = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True,
                            capture_output=True).stdout
    return [ROOT / name for name in output.decode().split("\0") if name]


@pytest.mark.parametrize("sample", [
    "AKIA" + "Q" * 16,
    "token = 'ghp_" + "a" * 36 + "'",
    "-----BEGIN RSA " + "PRIVATE KEY-----",
    'MQTT_PASSWORD = "' + "correct-horse-battery" + '"',
])
def test_planted_secret_is_detected(tmp_path, sample):
    leaked = tmp_path / "config.py"
    leaked.write_text(sample, encoding="utf-8")
    assert find_secrets(leaked.read_text(encoding="utf-8"))


@pytest.mark.parametrize(("name", "expected"), [
    (".env", True), (".env.local", True), ("prod.env", True),
    ("env.py", False), ("environment.md", False),
])
def test_env_file_names_are_recognised(name, expected):
    assert is_env_file(name) is expected


@pytest.mark.parametrize("sample", ['token = os.environ["GH_TOKEN"]', "GH_TOKEN: ${{ github.token }}",
                                    'password = ""'])
def test_references_are_not_secrets(sample):
    assert not find_secrets(sample)


def test_tracked_files_contain_no_secrets():
    files = tracked_files()
    assert files
    assert not any(is_env_file(name.name) for name in files)
    leaks = {str(path.relative_to(ROOT)): found for path in files if path.is_file()
             for found in [find_secrets(path.read_text(encoding="utf-8", errors="ignore"))] if found}
    assert leaks == {}

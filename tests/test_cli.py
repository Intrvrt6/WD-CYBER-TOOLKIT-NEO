import json
import subprocess
import sys


def test_cli_help():
    result = subprocess.run(
        [sys.executable, "-m", "backend.cli", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "serve" in result.stdout
    assert "caps" in result.stdout
    assert "init" in result.stdout


def test_cli_caps_outputs_json():
    result = subprocess.run(
        [sys.executable, "-m", "backend.cli", "caps"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert "cli_tools" in payload
    assert "python_modules" in payload

"""CLI parsing and offline behaviour tests."""

import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from rollcall.cli import SUBCOMMANDS, build_parser, main

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_module(*args):
    return subprocess.run(
        [sys.executable, "-m", "rollcall", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_module_help_exits_zero():
    result = run_module("--help")
    assert result.returncode == 0
    for command in SUBCOMMANDS:
        assert command in result.stdout


@pytest.mark.parametrize("command", SUBCOMMANDS)
def test_each_subcommand_help_exits_zero(command):
    result = run_module(command, "--help")
    assert result.returncode == 0
    assert command in result.stdout or "usage" in result.stdout.lower()


def test_run_parser_options():
    parser = build_parser()
    args = parser.parse_args(
        [
            "run",
            "--since",
            "2026-11-15",
            "--live-advisories",
            "--allowlist",
            "demo/probe-targets.json",
            "--db",
            "data/runs/test.sqlite",
        ]
    )
    assert args.command == "run"
    assert args.since == date(2026, 11, 15)
    assert args.live_advisories is True
    assert args.allowlist == "demo/probe-targets.json"
    assert args.db == "data/runs/test.sqlite"


def test_eval_parser_defaults_and_runs():
    parser = build_parser()
    args = parser.parse_args(["eval", "--runs", "5"])
    assert args.command == "eval"
    assert args.runs == 5
    default = parser.parse_args(["eval"])
    assert default.runs == 3


def test_no_command_prints_help_and_returns_zero(capsys):
    assert main([]) == 0
    assert "rollcall" in capsys.readouterr().out


def test_savings_requires_account_env(monkeypatch, capsys):
    monkeypatch.delenv("ROLLCALL_FIREWORKS_ACCOUNT", raising=False)
    assert main(["savings"]) == 2
    assert "ROLLCALL_FIREWORKS_ACCOUNT" in capsys.readouterr().err


def test_probe_refuses_host_not_on_allowlist(capsys):
    assert main(["probe", "evil.example", "--allowlist", str(REPO_ROOT / "demo/probe-targets.json")]) == 2
    assert "refused" in capsys.readouterr().err


def test_probe_refuses_raw_url(capsys):
    assert main(["probe", "http://127.0.0.1:5671", "--allowlist", str(REPO_ROOT / "demo/probe-targets.json")]) == 2
    assert "refused" in capsys.readouterr().err

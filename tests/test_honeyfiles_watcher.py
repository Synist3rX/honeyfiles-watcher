import subprocess
from pathlib import Path
from typing import Any

import pytest

from core.cli import run_cli
from core.decoy import DecoyManager
from core.monitor import HoneyfileMonitor


def _make_manager(tmp_path: Path, name: str = "decoy.env") -> DecoyManager:
    return DecoyManager(
        decoy_path=str(tmp_path / name),
        audit_key="honeyfile_alert",
        state_file=str(tmp_path / "state.json"),
        audit_rule_file=str(tmp_path / "99-honeyfile.rules"),
    )


def test_create_decoy_registers_managed_and_persists_state(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, "first.env")
    created = mgr.create_decoy(content="SECRET=FAKE\n", mode=0o600)

    assert created.exists()
    assert created.read_text(encoding="utf-8") == "SECRET=FAKE\n"
    assert str(created) in mgr.managed_decoys
    assert (tmp_path / "state.json").exists()

    reloaded = DecoyManager(
        decoy_path=str(tmp_path / "other.env"),
        state_file=str(tmp_path / "state.json"),
        audit_rule_file=str(tmp_path / "99-honeyfile.rules"),
    )
    assert str(created) in reloaded.managed_decoys


def test_cleanup_all_managed_removes_dynamic_decoys(tmp_path: Path) -> None:
    state_file = str(tmp_path / "state.json")
    rule_file = str(tmp_path / "99-honeyfile.rules")

    mgr_a = DecoyManager(
        decoy_path=str(tmp_path / "dir_a" / "one.env"),
        state_file=state_file,
        audit_rule_file=rule_file,
    )
    path_a = mgr_a.create_decoy()

    mgr_b = DecoyManager(
        decoy_path=str(tmp_path / "dir_b" / "two.env"),
        state_file=state_file,
        audit_rule_file=rule_file,
    )
    path_b = mgr_b.create_decoy()

    assert path_a.exists() and path_b.exists()

    result = mgr_b.cleanup_decoy(all_managed=True)
    assert not path_a.exists()
    assert not path_b.exists()
    assert result["remaining_managed"] == []


def test_read_alerts_history_then_live_and_deduplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr = _make_manager(tmp_path)
    mgr.create_decoy()
    monitor = HoneyfileMonitor(decoy_manager=mgr, alert_log=str(tmp_path / "alerts.log"))

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        start_idx = cmd.index("--start") + 1
        start_val = cmd[start_idx]
        if start_val == "today":
            stdout = "type=SYSCALL msg=audit(1.0:10): comm=\"cat\" exe=\"/usr/bin/cat\"\n"
        else:
            stdout = (
                "type=SYSCALL msg=audit(1.0:10): comm=\"cat\" exe=\"/usr/bin/cat\"\n"
                "type=SYSCALL msg=audit(2.0:11): comm=\"head\" exe=\"/usr/bin/head\"\n"
            )
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    emitted = monitor.read_alerts(
        poll_interval=0.01,
        start="today",
        live_start="recent",
        max_iterations=2,
    )

    assert emitted == 2
    assert calls[0][calls[0].index("--start") + 1] == "today"
    assert calls[1][calls[1].index("--start") + 1] == "recent"

    log_text = (tmp_path / "alerts.log").read_text(encoding="utf-8")
    assert "mode=history" in log_text
    assert "mode=live" in log_text


def test_read_alerts_stops_on_max_alerts_and_stop_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr = _make_manager(tmp_path)
    mgr.create_decoy()
    monitor = HoneyfileMonitor(decoy_manager=mgr, alert_log=str(tmp_path / "alerts.log"))

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        stdout = (
            "type=SYSCALL msg=audit(1.0:1): comm=\"cat\"\n"
            "type=SYSCALL msg=audit(2.0:2): comm=\"less\"\n"
            "type=SYSCALL msg=audit(3.0:3): comm=\"vim\"\n"
        )
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    emitted = monitor.read_alerts(
        poll_interval=0.01,
        start="now",
        max_alerts=2,
    )
    assert emitted == 2

    stop_file = tmp_path / "STOP.flag"
    stop_file.write_text("stop", encoding="utf-8")

    emitted_stopped = monitor.read_alerts(
        poll_interval=0.01,
        start="now",
        stop_file=str(stop_file),
    )
    assert emitted_stopped == 0


def test_cli_create_and_cleanup_all_managed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = str(tmp_path / "state.json")
    alert_log = str(tmp_path / "alerts.log")
    rule_file = str(tmp_path / "99-honeyfile.rules")
    decoy_file = str(tmp_path / "cli_decoy.env")

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""))

    rc_create = run_cli([
        "--decoy", decoy_file,
        "--state-file", state_file,
        "--alert-log", alert_log,
        "--rule-file", rule_file,
        "--create-only",
    ])
    assert rc_create == 0
    assert Path(decoy_file).exists()

    rc_clean = run_cli([
        "--decoy", decoy_file,
        "--state-file", state_file,
        "--alert-log", alert_log,
        "--rule-file", rule_file,
        "--cleanup",
        "--all-managed",
    ])
    assert rc_clean == 0
    assert not Path(decoy_file).exists()

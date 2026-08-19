"""Durable, content-free gateway dispatch for agent-bus inbox work."""
from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from gateway.agent_bus_dispatcher import (
    AGENT_BUS_DISPATCH_NOTICE,
    AgentBusDispatcher,
    _GATED_EXEC,
    agent_bus_dispatch_enabled,
)
from hermes_state import SessionDB


class FakeProcess:
    def __init__(self, returncode=None):
        self.returncode = returncode
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired("fake", float(timeout or 0))
        return self.returncode


class UnkillableProcess(FakeProcess):
    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


def _bus(tmp_path):
    return SessionDB(db_path=tmp_path / "state.db")


def test_prompt_is_content_free_and_spawn_args_have_no_mailbox_content(tmp_path, monkeypatch):
    db = _bus(tmp_path)
    try:
        monkeypatch.setenv("HERMES_YOLO_MODE", "1")
        monkeypatch.setenv("HERMES_ACCEPT_HOOKS", "1")
        db.send_agent_message("sender-secret", "recipient", {"payload_secret": "never prompt"})
        calls = []
        dispatcher = AgentBusDispatcher(
            profile="recipient", db_path=tmp_path / "state.db", config={},
            spawn=lambda args, **kwargs: calls.append((args, kwargs)) or FakeProcess(),
        )
        assert dispatcher.tick() is True
        args, kwargs = calls[0]
        assert args[-1] == AGENT_BUS_DISPATCH_NOTICE
        assert args[args.index("-t") + 1] == "agent_bus_dispatch"
        assert "--oneshot-fail-closed" in args
        assert "sender-secret" not in " ".join(args)
        assert "payload_secret" not in " ".join(args)
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["stdout"] is subprocess.DEVNULL
        assert kwargs["stderr"] is subprocess.DEVNULL
        assert kwargs["shell"] is False
        assert "HERMES_YOLO_MODE" not in kwargs["env"]
        assert "HERMES_ACCEPT_HOOKS" not in kwargs["env"]
        assert kwargs.get("start_new_session") is True or kwargs.get("creationflags")
        serialized = repr((args, kwargs))
        assert "sender-secret" not in serialized
        assert "payload_secret" not in serialized
    finally:
        db.close()


def test_duplicate_watcher_does_not_spawn_twice_and_active_child_suppresses_wake(tmp_path):
    db = _bus(tmp_path)
    try:
        db.send_agent_message("a", "b", {"task": "one"})
        db.send_agent_message("a", "b", {"task": "two"})
        spawned = []
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=lambda *a, **k: spawned.append(1) or FakeProcess()
        )
        assert dispatcher.tick() is True
        assert dispatcher.tick() is False
        assert spawned == [1]
    finally:
        db.close()


def test_child_exit_after_claim_retries_after_work_claim_expiry(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        now = [time.time()]
        process = FakeProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {},
            spawn=lambda *a, **k: process, clock=lambda: now[0],
        )
        assert dispatcher.tick()
        assert db.claim_agent_message(message_id, "b", lease_seconds=1)
        assert dispatcher.tick() is False
        assert process.terminated is False
        process.returncode = 0
        assert dispatcher.tick()
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["status"] == "claimed"
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_last_error"] == "child_unresolved"

        assert db.reclaim_expired_agent_message_claims(now[0] + 2) == 1
        now[0] = float(row["dispatch_next_attempt_at"]) + 1
        spawns = []
        replacement = AgentBusDispatcher(
            "b", tmp_path / "state.db", {},
            spawn=lambda *a, **k: spawns.append(1) or FakeProcess(),
            clock=lambda: now[0],
        )
        assert replacement.tick()
        assert spawns == [1]
    finally:
        db.close()


@pytest.mark.parametrize("outcome", ["nonzero", "timeout", "spawn"])
def test_failures_release_for_retry_with_backoff(tmp_path, outcome):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        now = [100.0]
        kwargs = {"clock": lambda: now[0]}
        if outcome == "spawn":
            def spawn(*a, **k):
                raise OSError("secret filesystem detail")
        else:
            process = FakeProcess(1 if outcome == "nonzero" else None)
            def spawn(*a, **k):
                return process
        config = {"turn_timeout_seconds": 1, "retry_backoff_seconds": 5}
        dispatcher = AgentBusDispatcher("b", tmp_path / "state.db", config, spawn=spawn, **kwargs)
        assert dispatcher.tick()
        if outcome == "timeout":
            now[0] = 102.0
        if outcome != "spawn":
            assert dispatcher.tick()
        row = db.get_agent_message(message_id)
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_next_attempt_at"] >= 105.0
        assert row["dispatch_last_error"] in {"child_nonzero", "child_timeout", "spawn_error"}
    finally:
        db.close()


def test_repeated_abandoned_owners_back_off_then_suspend_at_attempt_limit(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "abandoned"})
        now = [100.0]
        config = {
            "dispatch_max_attempts": 3,
            "retry_backoff_seconds": 5,
            "retry_backoff_max_seconds": 20,
        }
        for attempt in range(1, 4):
            lease = db.lease_agent_message_for_dispatch("b", lease_seconds=1, now=now[0])
            assert lease is not None
            assert db.bind_agent_message_dispatch_process(
                message_id, lease["dispatch_claim"], 999_999_999, 1.0,
            )
            now[0] += 2
            dispatcher = AgentBusDispatcher(
                "b", tmp_path / "state.db", config, clock=lambda: now[0],
                spawn=lambda *a, **k: pytest.fail("recovery must honor backoff/suspension"),
            )
            assert dispatcher.tick() is False
            row = db.get_agent_message(message_id)
            assert row is not None
            assert row["dispatch_attempts"] == attempt
            if attempt < 3:
                assert row["dispatch_state"] == "pending"
                assert row["dispatch_suspended"] == 0
                assert row["dispatch_next_attempt_at"] > now[0]
                now[0] = float(row["dispatch_next_attempt_at"]) + 1
            else:
                assert row["dispatch_state"] == "pending"
                assert row["dispatch_suspended"] == 1
                assert row["dispatch_last_error"] == "attempt_limit:owner_abandoned"
    finally:
        db.close()


def test_correlated_reply_and_restart_recover_leased_work(tmp_path):
    db = _bus(tmp_path)
    try:
        original = db.send_agent_message("a", "b", {"task": "one"})
        assert db.claim_agent_message(original, "b")
        reply = db.resolve_agent_message(original, "b", "done", reply_payload={"ok": True})
        lease = db.lease_agent_message_for_dispatch("a", lease_seconds=10)
        assert lease and lease["message_id"] == reply
        restarted = AgentBusDispatcher("a", tmp_path / "state.db", {}, spawn=lambda *a, **k: FakeProcess())
        assert restarted.tick() is False
        assert db.release_agent_message_dispatch(lease["message_id"], lease["dispatch_claim"], 0, "restart")
        assert restarted.tick() is True
    finally:
        db.close()


def test_expired_work_claim_preserves_independent_wake_owner(tmp_path, monkeypatch):
    db = _bus(tmp_path)
    try:
        now = [100.0]
        monkeypatch.setattr("hermes_state_agent_messages.time.time", lambda: now[0])
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        lease = db.lease_agent_message_for_dispatch("b", lease_seconds=10)
        assert lease
        now[0] = 111.0
        assert db.release_agent_message_dispatch(
            message_id, lease["dispatch_claim"], now[0], "owner_abandoned",
        )
        assert db.lease_agent_message_for_dispatch("b", lease_seconds=10)
        assert db.claim_agent_message(message_id, "b", lease_seconds=1)
        now[0] = 113.0
        assert db.reclaim_expired_agent_message_claims() == 1
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["status"] == "pending"
        assert row["dispatch_state"] == "leased"
        assert row["dispatch_claim"] is not None
        assert db.lease_agent_message_for_dispatch("b", lease_seconds=10) is None
    finally:
        db.close()


def test_expired_bound_dispatch_is_renewed_while_owner_process_lives(tmp_path, monkeypatch):
    import psutil

    db = _bus(tmp_path)
    try:
        now = [100.0]
        monkeypatch.setattr("hermes_state_agent_messages.time.time", lambda: now[0])
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        lease = db.lease_agent_message_for_dispatch("b", lease_seconds=1)
        assert lease
        assert db.bind_agent_message_dispatch_process(
            message_id,
            lease["dispatch_claim"],
            os.getpid(),
            psutil.Process(os.getpid()).create_time(),
        )
        now[0] = 102.0
        rows = db.list_expired_agent_message_dispatches("b", now[0])
        assert len(rows) == 1
        assert AgentBusDispatcher._dispatch_owner_alive(rows[0]) is True
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, clock=lambda: now[0],
            spawn=lambda *a, **k: pytest.fail("live owner must suppress duplicate spawn"),
        )
        assert dispatcher.tick() is False
        metadata = db.get_agent_message(message_id)
        assert metadata is not None
        assert metadata["dispatch_state"] == "leased"
        assert metadata["dispatch_expires_at"] > now[0]
    finally:
        db.close()


def test_expired_bound_dispatch_is_reclaimed_after_owner_process_dies(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "dead owner"})
        lease = db.lease_agent_message_for_dispatch(
            "b", lease_seconds=1, now=100.0,
        )
        assert lease is not None
        claim = lease["dispatch_claim"]
        assert db.bind_agent_message_dispatch_process(
            message_id, claim, 999_999_999, 1.0,
        )
        rows = db.list_expired_agent_message_dispatches("b", now=102.0)
        assert len(rows) == 1
        assert AgentBusDispatcher._dispatch_owner_alive(rows[0]) is False
        assert db.reclaim_agent_message_dispatch(
            message_id, claim, now=102.0,
        )
        replacement = db.lease_agent_message_for_dispatch(
            "b", lease_seconds=10, now=102.0,
        )
        assert replacement is not None
        assert replacement["message_id"] == message_id
        assert replacement["dispatch_claim"] != claim
    finally:
        db.close()


def test_owner_access_denied_is_unknown_not_dead(monkeypatch):
    import psutil

    monkeypatch.setattr(
        psutil, "Process",
        MagicMock(side_effect=psutil.AccessDenied(pid=1234)),
    )
    assert AgentBusDispatcher._dispatch_owner_alive({
        "dispatch_owner_pid": 1234,
        "dispatch_owner_started_at": 1.0,
    }) is None


def test_reused_leader_pid_still_scans_persisted_process_group(monkeypatch):
    import psutil

    reused_leader = MagicMock()
    reused_leader.create_time.return_value = 1.5
    descendant = MagicMock(pid=5678)
    descendant.status.return_value = psutil.STATUS_SLEEPING
    monkeypatch.setattr(psutil, "Process", lambda _pid: reused_leader)
    monkeypatch.setattr(psutil, "process_iter", lambda _attrs: [descendant])
    monkeypatch.setattr(os, "getpgid", lambda _pid: 1234)

    assert AgentBusDispatcher._dispatch_owner_alive({
        "dispatch_owner_pid": 1234,
        "dispatch_owner_started_at": 1.0,
    }) is True


def test_cleanup_refuses_to_signal_reused_leader_process_group(monkeypatch, tmp_path):
    import psutil

    process = FakeProcess()
    setattr(process, "pid", 1234)
    dispatcher = AgentBusDispatcher("b", tmp_path / "state.db", {})
    dispatcher.process = process
    dispatcher.owner_started_at = 1.0
    reused_leader = MagicMock()
    reused_leader.create_time.return_value = 1.5
    monkeypatch.setattr(psutil, "Process", lambda _pid: reused_leader)
    killpg = MagicMock()
    monkeypatch.setattr(os, "killpg", killpg)

    assert dispatcher._terminate_process_tree() is False
    killpg.assert_not_called()


def test_release_database_exception_stops_and_retains_local_ownership(tmp_path, monkeypatch):
    process = FakeProcess()
    dispatcher = AgentBusDispatcher("b", tmp_path / "state.db", {}, spawn=lambda *a, **k: process)
    dispatcher.process = process
    dispatcher.lease = {
        "message_id": 1,
        "dispatch_claim": "claim",
        "dispatch_attempts": 1,
    }
    monkeypatch.setattr(dispatcher, "_db", MagicMock(side_effect=OSError("database unavailable")))

    dispatcher._release("child_nonzero")

    assert dispatcher.stopped is True
    assert dispatcher.process is process
    assert dispatcher.lease is not None


def test_unknown_owner_liveness_retains_expired_dispatch(tmp_path, monkeypatch):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "unknown owner"})
        lease = db.lease_agent_message_for_dispatch(
            "b", lease_seconds=1, now=100.0,
        )
        assert lease is not None
        assert db.bind_agent_message_dispatch_process(
            message_id, lease["dispatch_claim"], 999_999_999, 1.0,
        )
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, clock=lambda: 102.0,
            spawn=lambda *a, **k: pytest.fail("unknown owner must suppress wake"),
        )
        monkeypatch.setattr(dispatcher, "_dispatch_owner_alive", lambda _row: None)
        assert dispatcher.tick() is False
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_state"] == "leased"
        assert row["dispatch_claim"] == lease["dispatch_claim"]
        assert row["dispatch_expires_at"] > 102.0
    finally:
        db.close()


def test_two_contenders_only_one_dispatch_lease(tmp_path):
    db = _bus(tmp_path)
    try:
        db.send_agent_message("a", "b", {"task": "one"})
        barrier = threading.Barrier(2, timeout=5)

        def lease_once():
            contender = SessionDB(db_path=tmp_path / "state.db")
            try:
                barrier.wait()
                return contender.lease_agent_message_for_dispatch("b", 60)
            finally:
                contender.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            leases = list(pool.map(lambda _: lease_once(), range(2)))
        assert sum(lease is not None for lease in leases) == 1
    finally:
        db.close()


def test_done_or_error_message_is_never_dispatched_again(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        assert db.claim_agent_message(message_id, "b")
        db.resolve_agent_message(message_id, "b", "done")
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=lambda *a, **k: FakeProcess()
        )
        assert dispatcher.tick() is False
    finally:
        db.close()


def test_dispatch_gate_fails_closed_without_enabled_authorized_routable_toolset():
    base = {"enabled": True, "routes": {"a": ["b"]}, "dispatch_in_gateway": True}
    assert agent_bus_dispatch_enabled(base, "b", {"telegram": {"agent_bus"}})
    assert not agent_bus_dispatch_enabled(base, "a", {"telegram": {"agent_bus"}})
    assert not agent_bus_dispatch_enabled({**base, "enabled": False}, "b", {"telegram": {"agent_bus"}})
    assert not agent_bus_dispatch_enabled({**base, "routes": {}}, "b", {"telegram": {"agent_bus"}})
    assert not agent_bus_dispatch_enabled(base, "b", {"telegram": {"terminal"}})


def test_shutdown_terminates_active_child(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        process = FakeProcess()
        dispatcher = AgentBusDispatcher("b", tmp_path / "state.db", {}, spawn=lambda *a, **k: process)
        dispatcher.tick()
        dispatcher.stop()
        assert process.terminated
        row = db.get_agent_message_dispatch_metadata(message_id)
        assert row is not None
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_last_error"] == "gateway_shutdown"
    finally:
        db.close()


def test_stop_at_attempt_cap_suspends_across_dispatcher_restart(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "poison"})
        process = FakeProcess()
        config = {"dispatch_max_attempts": 1}
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", config,
            spawn=lambda *a, **k: process,
        )
        assert dispatcher.tick() is True
        dispatcher.stop()
        assert process.terminated
        row = db.get_agent_message_dispatch_metadata(message_id)
        assert row is not None
        assert row["dispatch_attempts"] == 1
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "attempt_limit:gateway_shutdown"

        restarted = AgentBusDispatcher(
            "b", tmp_path / "state.db", config,
            spawn=lambda *a, **k: pytest.fail("suspended work must not spawn"),
        )
        assert restarted.tick() is False
    finally:
        db.close()


def test_stopped_watcher_is_a_noop_without_opening_the_database():
    dispatcher = AgentBusDispatcher("b", "/does/not/matter", {})
    dispatcher.stop()
    assert asyncio.run(dispatcher.watch_once()) is False


def test_unsafe_short_lease_is_raised_above_live_child_lifecycle(tmp_path):
    db = _bus(tmp_path)
    try:
        db.send_agent_message("a", "b", {"task": "one"})
        now = [100.0]
        first = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"dispatch_lease_seconds": 1, "turn_timeout_seconds": 60,
             "poll_interval_seconds": 1},
            spawn=lambda *a, **k: FakeProcess(), clock=lambda: now[0],
        )
        second_spawns = []
        second = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"dispatch_lease_seconds": 1, "turn_timeout_seconds": 60,
             "poll_interval_seconds": 1},
            spawn=lambda *a, **k: second_spawns.append(1) or FakeProcess(),
            clock=lambda: now[0],
        )
        assert first.tick()
        now[0] = 102.0
        assert first.tick() is False
        assert second.tick() is False
        assert second_spawns == []
    finally:
        db.close()


def test_unkillable_child_durably_suspends_duplicate_dispatch(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        now = [100.0]
        process = UnkillableProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"dispatch_lease_seconds": 1, "turn_timeout_seconds": 1,
             "poll_interval_seconds": 1},
            spawn=lambda *a, **k: process, clock=lambda: now[0],
        )
        assert dispatcher.tick()
        now[0] = 102.0
        assert dispatcher.tick() is False
        assert dispatcher.process is process
        assert dispatcher.lease is not None
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "process_cleanup_failed:child_timeout"

        now[0] = 10_000.0
        other_spawns = []
        other = AgentBusDispatcher(
            "b", tmp_path / "state.db", {},
            spawn=lambda *a, **k: other_spawns.append(1), clock=lambda: now[0],
        )
        assert other.tick() is False
        assert other_spawns == []
    finally:
        db.close()


def test_cleanup_guard_database_failure_still_stops_local_dispatcher(tmp_path, monkeypatch):
    db = _bus(tmp_path)
    try:
        db.send_agent_message("a", "b", {"task": "one"})
        now = [100.0]
        process = UnkillableProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"turn_timeout_seconds": 1, "poll_interval_seconds": 1},
            spawn=lambda *a, **k: process, clock=lambda: now[0],
        )
        assert dispatcher.tick()

        def unavailable_db():
            raise OSError("state database unavailable")

        monkeypatch.setattr(dispatcher, "_db", unavailable_db)
        now[0] = 102.0
        assert dispatcher.tick() is False
        assert dispatcher.stopped is True
        assert dispatcher.process is process
        assert dispatcher.lease is not None
    finally:
        db.close()


def test_lease_renewal_database_failure_contains_and_suspends_child(tmp_path, monkeypatch):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        now = [100.0]
        process = FakeProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"turn_timeout_seconds": 60, "poll_interval_seconds": 1},
            spawn=lambda *a, **k: process, clock=lambda: now[0],
        )
        assert dispatcher.tick()
        monkeypatch.setattr(
            dispatcher, "_renew_lease",
            MagicMock(side_effect=OSError("state database unavailable")),
        )
        now[0] = 101.0
        assert dispatcher.tick() is False
        assert process.terminated is True
        assert dispatcher.stopped is True
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "lease_renewal_error"
    finally:
        db.close()


def test_shutdown_with_unkillable_child_durably_suspends_dispatch(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "one"})
        process = UnkillableProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=lambda *a, **k: process,
        )
        assert dispatcher.tick()

        dispatcher.stop()

        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "process_cleanup_failed:gateway_shutdown"
    finally:
        db.close()


def test_claimed_child_nonzero_at_attempt_limit_stays_suspended_after_claim_expiry(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "claimed poison"})
        process = FakeProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {"dispatch_max_attempts": 1},
            spawn=lambda *a, **k: process,
        )
        assert dispatcher.tick()
        assert db.claim_agent_message(message_id, "b", lease_seconds=1)
        process.returncode = 1
        assert dispatcher.tick()
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["status"] == "claimed"
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "attempt_limit:child_nonzero"

        assert db.reclaim_expired_agent_message_claims(time.time() + 2) == 1
        spawns = []
        replacement = AgentBusDispatcher(
            "b", tmp_path / "state.db", {},
            spawn=lambda *a, **k: spawns.append(1),
        )
        assert replacement.tick() is False
        assert spawns == []
    finally:
        db.close()


def test_claimed_child_uncertain_cleanup_stays_suspended_after_claim_expiry(tmp_path):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "claimed live"})
        now = [100.0]
        process = UnkillableProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"turn_timeout_seconds": 1, "poll_interval_seconds": 1},
            spawn=lambda *a, **k: process, clock=lambda: now[0],
        )
        assert dispatcher.tick()
        assert db.claim_agent_message(message_id, "b", lease_seconds=1)
        now[0] = 102.0
        assert dispatcher.tick() is False
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["status"] == "claimed"
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "process_cleanup_failed:child_timeout"

        assert db.reclaim_expired_agent_message_claims(time.time() + 2) == 1
        spawns = []
        replacement = AgentBusDispatcher(
            "b", tmp_path / "state.db", {},
            spawn=lambda *a, **k: spawns.append(1),
        )
        assert replacement.tick() is False
        assert spawns == []
    finally:
        db.close()


def test_attempt_limit_suspends_poison_message_without_starving_later_work(tmp_path):
    db = _bus(tmp_path)
    try:
        poison = db.send_agent_message("a", "b", {"task": "poison"})
        now = [100.0]

        def fail_spawn(*args, **kwargs):
            raise OSError("boom")

        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db",
            {"dispatch_max_attempts": 2, "retry_backoff_seconds": 1},
            spawn=fail_spawn, clock=lambda: now[0],
        )
        assert dispatcher.tick()
        now[0] = 102.0
        assert dispatcher.tick()
        row = db.get_agent_message(poison)
        assert row is not None
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_suspended_at"] == now[0]
        assert row["dispatch_last_error"] == "attempt_limit:spawn_error"

        later = db.send_agent_message("a", "b", {"task": "later"})
        process = FakeProcess()
        dispatcher.spawn = lambda *a, **k: process
        assert dispatcher.tick()
        assert dispatcher.lease is not None
        assert dispatcher.lease["message_id"] == later
    finally:
        db.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX pipe-gated exec")
def test_gated_exec_eof_exits_without_running_target(tmp_path):
    sentinel = tmp_path / "must-not-run"
    read_fd, write_fd = os.pipe()
    process = subprocess.Popen(
        [
            sys.executable, "-c", _GATED_EXEC, str(read_fd),
            sys.executable, "-c",
            f"from pathlib import Path;Path({str(sentinel)!r}).touch()",
        ],
        pass_fds=(read_fd,), start_new_session=True,
    )
    os.close(read_fd)
    os.close(write_fd)
    assert process.wait(timeout=3) == 75
    assert not sentinel.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX pipe-gated exec")
def test_gateway_crash_before_owner_bind_cannot_leave_executing_child(tmp_path):
    db_path = tmp_path / "state.db"
    db = SessionDB(db_path)
    wrapper_pid = None
    harness = None
    try:
        message_id = db.send_agent_message("a", "b", {"task": "bind window"})
        marker = tmp_path / "wrapper.pid"
        repo = Path(__file__).resolve().parents[2]
        script = (
            "import time\n"
            "from pathlib import Path\n"
            "from hermes_state import SessionDB\n"
            "from gateway.agent_bus_dispatcher import AgentBusDispatcher\n"
            f"marker=Path({str(marker)!r})\n"
            "def stalled(self,message_id,dispatch_claim,pid,started):\n"
            "    marker.write_text(str(pid))\n"
            "    time.sleep(60)\n"
            "    return False\n"
            "SessionDB.bind_agent_message_dispatch_process=stalled\n"
            f"AgentBusDispatcher('b',{str(db_path)!r},{{}}).tick()\n"
        )
        harness = subprocess.Popen(
            [sys.executable, "-c", script], cwd=repo,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not marker.exists():
            if harness.poll() is not None:
                break
            time.sleep(0.01)
        error = (
            harness.stderr.read()
            if harness.poll() is not None and harness.stderr is not None else ""
        )
        assert marker.exists(), error
        wrapper_pid = int(marker.read_text())

        harness.kill()
        harness.wait(timeout=3)
        deadline = time.monotonic() + 3
        state = ""
        while time.monotonic() < deadline:
            result = subprocess.run(
                ["ps", "-p", str(wrapper_pid), "-o", "stat="],
                capture_output=True, text=True, check=False,
            )
            state = result.stdout.strip()
            if not state or state.startswith("Z"):
                break
            time.sleep(0.02)
        assert not state or state.startswith("Z")

        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["status"] == "pending"
        assert row["dispatch_state"] == "leased"
        assert row["dispatch_owner_pid"] is None
        restarted = AgentBusDispatcher(
            "b",
            db_path,
            {"dispatch_max_attempts": 1},
            clock=lambda: time.time() + 1_000,
            spawn=lambda *a, **k: pytest.fail("attempt-capped work must not respawn"),
        )
        assert restarted.tick() is False
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_suspended"] == 1
        assert row["dispatch_last_error"] == "attempt_limit:owner_abandoned"
    finally:
        if harness is not None and harness.poll() is None:
            harness.kill()
            harness.wait(timeout=3)
        if wrapper_pid is not None:
            try:
                os.killpg(wrapper_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        db.close()


def test_stop_serializes_with_tick_paused_after_database_lease(tmp_path, monkeypatch):
    db = _bus(tmp_path)
    try:
        message_id = db.send_agent_message("a", "b", {"task": "shutdown race"})
        process = FakeProcess()
        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=lambda *a, **k: process,
        )
        leased = threading.Event()
        resume_tick = threading.Event()
        stop_returned = threading.Event()
        first_connection = [True]
        original_db = dispatcher._db

        def controlled_db():
            connection = original_db()
            if first_connection[0]:
                first_connection[0] = False
                original_lease = connection.lease_agent_message_for_dispatch

                def blocking_lease(*args, **kwargs):
                    lease = original_lease(*args, **kwargs)
                    leased.set()
                    assert resume_tick.wait(timeout=5)
                    return lease

                connection.lease_agent_message_for_dispatch = blocking_lease
            return connection

        monkeypatch.setattr(dispatcher, "_db", controlled_db)
        tick_result = []
        tick_thread = threading.Thread(target=lambda: tick_result.append(dispatcher.tick()))

        def stop_dispatcher():
            dispatcher.stop()
            stop_returned.set()

        stop_thread = threading.Thread(target=stop_dispatcher)
        tick_thread.start()
        assert leased.wait(timeout=5)
        stop_thread.start()
        time.sleep(0.05)
        assert not stop_returned.is_set()
        resume_tick.set()
        tick_thread.join(timeout=5)
        stop_thread.join(timeout=5)

        assert tick_result == [True]
        assert stop_returned.is_set()
        assert process.terminated is True
        assert dispatcher.process is None
        assert dispatcher.lease is None
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_state"] == "pending"
        assert row["dispatch_last_error"] == "gateway_shutdown"
    finally:
        db.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-tree containment")
def test_shutdown_terminates_real_spawned_process_tree(tmp_path):
    db = _bus(tmp_path)
    child_pid = None
    try:
        db.send_agent_message("a", "b", {"task": "one"})
        pid_file = tmp_path / "child.pid"
        code = (
            "import pathlib,subprocess,sys,time;"
            f"p=subprocess.Popen([sys.executable,'-c','import signal,time;signal.signal(signal.SIGTERM,lambda *_:None);time.sleep(60)']);"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid));"
            "time.sleep(60)"
        )

        def spawn(_args, **kwargs):
            return subprocess.Popen([sys.executable, "-c", code], **kwargs)

        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=spawn,
        )
        assert dispatcher.tick()
        deadline = time.monotonic() + 3
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert pid_file.exists()
        child_pid = int(pid_file.read_text())

        dispatcher.stop()
        assert dispatcher.process is None
        deadline = time.monotonic() + 3
        state = ""
        while time.monotonic() < deadline:
            result = subprocess.run(
                ["ps", "-p", str(child_pid), "-o", "stat="],
                capture_output=True, text=True, check=False,
            )
            state = result.stdout.strip()
            if not state or state.startswith("Z"):
                break
            time.sleep(0.02)
        assert not state or state.startswith("Z")
    finally:
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        db.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group containment")
def test_successful_leader_exit_still_terminates_surviving_descendant(tmp_path):
    db = _bus(tmp_path)
    child_pid = None
    try:
        db.send_agent_message("a", "b", {"task": "leader exits"})
        pid_file = tmp_path / "orphan.pid"
        code = (
            "import pathlib,subprocess,sys;"
            f"p=subprocess.Popen([sys.executable,'-c','import signal,time;signal.signal(signal.SIGTERM,lambda *_:None);time.sleep(60)']);"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))"
        )

        def spawn(_args, **kwargs):
            return subprocess.Popen([sys.executable, "-c", code], **kwargs)

        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=spawn,
        )
        assert dispatcher.tick()
        leader = dispatcher.process
        assert leader is not None
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if pid_file.exists() and leader.poll() is not None:
                break
            time.sleep(0.01)
        assert pid_file.exists()
        assert leader.poll() == 0
        child_pid = int(pid_file.read_text())

        assert dispatcher.tick() is True
        assert dispatcher.process is None
        deadline = time.monotonic() + 3
        state = ""
        while time.monotonic() < deadline:
            result = subprocess.run(
                ["ps", "-p", str(child_pid), "-o", "stat="],
                capture_output=True, text=True, check=False,
            )
            state = result.stdout.strip()
            if not state or state.startswith("Z"):
                break
            time.sleep(0.02)
        assert not state or state.startswith("Z")
    finally:
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        db.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group containment")
def test_shutdown_after_leader_exit_terminates_descendant_before_release(tmp_path):
    db = _bus(tmp_path)
    child_pid = None
    try:
        message_id = db.send_agent_message("a", "b", {"task": "shutdown race"})
        pid_file = tmp_path / "shutdown-orphan.pid"
        code = (
            "import pathlib,subprocess,sys;"
            f"p=subprocess.Popen([sys.executable,'-c','import signal,time;signal.signal(signal.SIGTERM,lambda *_:None);time.sleep(60)']);"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))"
        )

        def spawn(_args, **kwargs):
            return subprocess.Popen([sys.executable, "-c", code], **kwargs)

        dispatcher = AgentBusDispatcher(
            "b", tmp_path / "state.db", {}, spawn=spawn,
        )
        assert dispatcher.tick()
        leader = dispatcher.process
        assert leader is not None
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if pid_file.exists() and leader.poll() is not None:
                break
            time.sleep(0.01)
        assert pid_file.exists()
        assert leader.poll() == 0
        child_pid = int(pid_file.read_text())

        dispatcher.stop()
        assert dispatcher.process is None
        row = db.get_agent_message(message_id)
        assert row is not None
        assert row["dispatch_state"] == "pending"

        deadline = time.monotonic() + 3
        state = ""
        while time.monotonic() < deadline:
            result = subprocess.run(
                ["ps", "-p", str(child_pid), "-o", "stat="],
                capture_output=True, text=True, check=False,
            )
            state = result.stdout.strip()
            if not state or state.startswith("Z"):
                break
            time.sleep(0.02)
        assert not state or state.startswith("Z")
    finally:
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        db.close()

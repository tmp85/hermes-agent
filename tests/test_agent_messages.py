"""Behavior tests for the shared in-instance agent message bus."""

from __future__ import annotations

import threading
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from hermes_state import SessionDB


@pytest.fixture()
def bus(tmp_path):
    db = SessionDB(db_path=tmp_path / "state.db")
    yield db
    db.close()


def test_send_fetch_claim_resolve_reply_round_trip(bus):
    message_id = bus.send_agent_message(
        sender="a",
        recipient="b",
        payload={"task": "x"},
    )

    inbox = bus.fetch_agent_inbox("b")
    assert [row["id"] for row in inbox] == [message_id]
    assert inbox[0]["payload"] == {"task": "x"}
    assert inbox[0]["status"] == "pending"

    assert bus.claim_agent_message(message_id, "b", lease_seconds=60) is True
    assert bus.claim_agent_message(message_id, "b", lease_seconds=60) is False

    reply_id = bus.resolve_agent_message(
        message_id,
        recipient="b",
        status="done",
        reply_payload={"ok": True},
        reply_kind="reply",
    )
    assert isinstance(reply_id, int)

    replies = bus.fetch_agent_inbox("a")
    assert len(replies) == 1
    assert replies[0]["id"] == reply_id
    assert replies[0]["reply_to"] == message_id
    assert replies[0]["sender"] == "b"
    assert replies[0]["payload"] == {"ok": True}


def test_inbox_is_recipient_scoped_and_oldest_first(bus):
    first = bus.send_agent_message("a", "b", {"n": 1})
    bus.send_agent_message("a", "c", {"n": 2})
    third = bus.send_agent_message("a", "b", {"n": 3}, kind="request")

    assert [row["id"] for row in bus.fetch_agent_inbox("b")] == [first, third]
    assert [row["id"] for row in bus.fetch_agent_inbox("b", kind="request")] == [third]


def test_sender_scoped_dedupe_key_returns_original_message(bus):
    first = bus.send_agent_message(
        "a", "b", {"task": "once"}, dedupe_key="handoff-17"
    )
    retry = bus.send_agent_message(
        "a", "b", {"task": "once"}, dedupe_key="handoff-17"
    )
    other_sender = bus.send_agent_message(
        "c", "b", {"task": "once"}, dedupe_key="handoff-17"
    )

    assert retry == first
    assert other_sender != first
    assert [row["id"] for row in bus.fetch_agent_inbox("b")] == [first, other_sender]


def test_existing_database_reconciles_dedupe_column_before_index(tmp_path):
    db_path = tmp_path / "legacy-state.db"
    db = SessionDB(db_path=db_path)
    try:
        db.send_agent_message("a", "b", {"task": "legacy"})
    finally:
        db.close()

    with sqlite3.connect(db_path) as conn:
        conn.execute("DROP INDEX idx_agent_messages_sender_dedupe")
        conn.execute("ALTER TABLE agent_messages DROP COLUMN dedupe_key")

    reopened = SessionDB(db_path=db_path)
    try:
        message_id = reopened.send_agent_message(
            "a", "b", {"task": "new"}, dedupe_key="stable"
        )
        assert reopened.send_agent_message(
            "a", "b", {"task": "new"}, dedupe_key="stable"
        ) == message_id
    finally:
        reopened.close()


def test_invalid_message_contracts_are_rejected(bus):
    with pytest.raises(ValueError, match="payload must be a JSON object"):
        bus.send_agent_message("a", "b", ["not", "an", "object"])
    with pytest.raises(ValueError, match="kind"):
        bus.send_agent_message("a", "b", {}, kind="broadcast")
    with pytest.raises(ValueError, match="payload exceeds"):
        bus.send_agent_message("a", "b", {"body": "x" * 40_000})
    with pytest.raises(ValueError, match="status"):
        bus.fetch_agent_inbox("b", statuses=("bogus",))


def test_foreign_recipient_cannot_claim_or_resolve(bus):
    message_id = bus.send_agent_message("a", "b", {"task": "x"})
    assert bus.claim_agent_message(message_id, "c") is False
    assert bus.claim_agent_message(message_id, "b") is True
    with pytest.raises(ValueError, match="not claimed by recipient"):
        bus.resolve_agent_message(message_id, recipient="c", status="done")


def test_expired_claim_is_recoverable(bus, monkeypatch):
    now = [1_000.0]
    monkeypatch.setattr("hermes_state_agent_messages.time.time", lambda: now[0])
    message_id = bus.send_agent_message("a", "b", {"task": "x"})
    assert bus.claim_agent_message(message_id, "b", lease_seconds=10)

    now[0] = 1_011.0
    inbox = bus.fetch_agent_inbox("b")
    assert [row["id"] for row in inbox] == [message_id]
    assert inbox[0]["status"] == "pending"
    assert bus.claim_agent_message(message_id, "b", lease_seconds=10)


def test_claim_renewal_extends_lease(bus, monkeypatch):
    now = [2_000.0]
    monkeypatch.setattr("hermes_state_agent_messages.time.time", lambda: now[0])
    message_id = bus.send_agent_message("a", "b", {"task": "x"})
    assert bus.claim_agent_message(message_id, "b", lease_seconds=10)

    now[0] = 2_005.0
    assert bus.renew_agent_message_claim(message_id, "b", lease_seconds=20)
    now[0] = 2_016.0
    assert bus.fetch_agent_inbox("b") == []
    assert bus.fetch_agent_inbox("b", statuses=("claimed",))[0]["id"] == message_id


def test_two_connections_claim_exactly_once(tmp_path):
    path = tmp_path / "state.db"
    seed = SessionDB(db_path=path)
    message_id = seed.send_agent_message("a", "b", {"task": "race"})
    seed.close()

    barrier = threading.Barrier(2, timeout=5)

    def attempt_claim():
        db = SessionDB(db_path=path)
        try:
            barrier.wait()
            return db.claim_agent_message(message_id, "b", lease_seconds=60)
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt_claim(), range(2)))

    assert sorted(results) == [False, True]


def test_schema_addition_preserves_existing_sessions_and_messages(tmp_path):
    path = tmp_path / "state.db"
    db = SessionDB(db_path=path)
    db.create_session("existing", source="cli")
    db.append_message("existing", role="user", content="keep me")
    db.send_agent_message("a", "b", {"task": "new table"})

    assert db.get_session("existing") is not None
    assert db.get_messages("existing")[0]["content"] == "keep me"
    db.close()

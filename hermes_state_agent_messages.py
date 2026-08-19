"""SQLite persistence mixin for correlated cross-profile agent messages."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional


class AgentMessageMixin:
    """Transactional message-bus operations mixed into :class:`SessionDB`."""

    _AGENT_MESSAGE_KINDS = frozenset(
        {"task", "request", "reply", "approval", "denial"}
    )
    _AGENT_MESSAGE_STATUSES = frozenset(
        {"pending", "claimed", "done", "error"}
    )
    _AGENT_MESSAGE_RESOLUTION_STATUSES = frozenset({"done", "error"})
    _AGENT_MESSAGE_MAX_PAYLOAD_BYTES = 32 * 1024

    @classmethod
    def _normalize_agent_message_payload(cls, payload: Dict[str, Any]) -> str:
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        try:
            encoded = json.dumps(
                payload,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"payload must be JSON serializable: {exc}") from exc
        size = len(encoded.encode("utf-8"))
        if size > cls._AGENT_MESSAGE_MAX_PAYLOAD_BYTES:
            raise ValueError(
                "payload exceeds "
                f"{cls._AGENT_MESSAGE_MAX_PAYLOAD_BYTES} byte limit"
            )
        return encoded

    @staticmethod
    def _normalize_agent_identity(value: str, field: str) -> str:
        normalized = str(value or "").strip()
        if not normalized:
            raise ValueError(f"{field} is required")
        if len(normalized) > 128:
            raise ValueError(f"{field} exceeds 128 characters")
        return normalized

    @classmethod
    def _validate_agent_message_kind(cls, kind: str) -> str:
        normalized = str(kind or "").strip().lower()
        if normalized not in cls._AGENT_MESSAGE_KINDS:
            raise ValueError(f"invalid agent message kind: {kind!r}")
        return normalized

    @classmethod
    def _validate_agent_message_statuses(cls, statuses) -> tuple[str, ...]:
        if isinstance(statuses, str):
            statuses = (statuses,)
        normalized = tuple(str(status).strip().lower() for status in statuses or ())
        if not normalized:
            raise ValueError("at least one status is required")
        invalid = set(normalized) - cls._AGENT_MESSAGE_STATUSES
        if invalid:
            raise ValueError(f"invalid agent message status: {sorted(invalid)!r}")
        return normalized

    def send_agent_message(
        self,
        sender: str,
        recipient: str,
        payload: Dict[str, Any],
        kind: str = "task",
        reply_to: Optional[int] = None,
        dedupe_key: Optional[str] = None,
    ) -> int:
        sender = self._normalize_agent_identity(sender, "sender")
        recipient = self._normalize_agent_identity(recipient, "recipient")
        kind = self._validate_agent_message_kind(kind)
        payload_json = self._normalize_agent_message_payload(payload)
        if dedupe_key is not None:
            dedupe_key = str(dedupe_key).strip() or None
            if dedupe_key and len(dedupe_key) > 128:
                raise ValueError("dedupe_key exceeds 128 characters")
        created_at = time.time()

        def _do(conn):
            cursor = conn.execute(
                """INSERT INTO agent_messages
                   (sender, recipient, kind, payload, status, reply_to, created_at,
                    dedupe_key)
                   VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
                   ON CONFLICT(sender, dedupe_key) WHERE dedupe_key IS NOT NULL
                   DO NOTHING""",
                (
                    sender,
                    recipient,
                    kind,
                    payload_json,
                    reply_to,
                    created_at,
                    dedupe_key,
                ),
            )
            if cursor.rowcount == 0:
                row = conn.execute(
                    "SELECT id FROM agent_messages WHERE sender = ? AND dedupe_key = ?",
                    (sender, dedupe_key),
                ).fetchone()
                if row is None:
                    raise RuntimeError("deduplicated agent message vanished")
                return int(row["id"] if isinstance(row, sqlite3.Row) else row[0])
            return int(cursor.lastrowid)

        return self._execute_write(_do)

    def _reclaim_expired_agent_messages(self, now: Optional[float] = None) -> int:
        now = time.time() if now is None else float(now)

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET status = 'pending', claimed_at = NULL, claimed_by = NULL,
                       claim_expires_at = NULL
                   WHERE status = 'claimed'
                     AND claim_expires_at IS NOT NULL
                     AND claim_expires_at <= ?""",
                (now,),
            )
            return int(cursor.rowcount)

        return self._execute_write(_do)

    def reclaim_expired_agent_message_claims(self, now: Optional[float] = None) -> int:
        """Reclaim expired work claims without discarding live wake ownership."""
        return self._reclaim_expired_agent_messages(now)

    def lease_agent_message_for_dispatch(
        self, recipient: str, lease_seconds: float = 300, now: Optional[float] = None
    ) -> Optional[Dict[str, Any]]:
        """Atomically lease the oldest due pending delivery without reading payload."""
        recipient = self._normalize_agent_identity(recipient, "recipient")
        lease_seconds = float(lease_seconds)
        if lease_seconds <= 0 or lease_seconds > 86_400:
            raise ValueError("lease_seconds must be greater than 0 and at most 86400")
        now = time.time() if now is None else float(now)
        claim = uuid.uuid4().hex

        def _do(conn):
            row = conn.execute(
                """SELECT id FROM agent_messages
                   WHERE recipient = ? AND status = 'pending'
                     AND dispatch_suspended = 0
                     AND dispatch_state = 'pending'
                     AND COALESCE(dispatch_next_attempt_at, 0) <= ?
                   ORDER BY created_at ASC, id ASC LIMIT 1""",
                (recipient, now),
            ).fetchone()
            if row is None:
                return None
            message_id = int(row["id"] if isinstance(row, sqlite3.Row) else row[0])
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET dispatch_state = 'leased', dispatch_claim = ?,
                       dispatch_claimed_at = ?, dispatch_expires_at = ?,
                       dispatch_owner_pid = NULL, dispatch_owner_started_at = NULL,
                       dispatch_attempts = COALESCE(dispatch_attempts, 0) + 1
                   WHERE id = ? AND recipient = ? AND status = 'pending'
                     AND dispatch_state = 'pending'""",
                (claim, now, now + lease_seconds, message_id, recipient),
            )
            if cursor.rowcount != 1:
                return None
            return {
                "message_id": message_id,
                "dispatch_claim": claim,
                "dispatch_expires_at": now + lease_seconds,
            }

        return self._execute_write(_do)

    def bind_agent_message_dispatch_process(
        self, message_id: int, dispatch_claim: str, pid: int, started_at: float,
    ) -> bool:
        """Bind a leased wake to its local OS process identity."""
        pid = int(pid)
        if pid <= 0:
            raise ValueError("pid must be positive")

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET dispatch_owner_pid = ?, dispatch_owner_started_at = ?
                   WHERE id = ? AND dispatch_state = 'leased'
                     AND dispatch_claim = ? AND dispatch_owner_pid IS NULL""",
                (pid, float(started_at), int(message_id), str(dispatch_claim)),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def list_expired_agent_message_dispatches(
        self, recipient: str, now: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """Return content-free expired ownership rows for liveness reconciliation."""
        recipient = self._normalize_agent_identity(recipient, "recipient")
        now = time.time() if now is None else float(now)
        with self._read_ctx() as conn:
            rows = conn.execute(
                """SELECT id, dispatch_claim, dispatch_owner_pid,
                          dispatch_owner_started_at, dispatch_attempts
                   FROM agent_messages
                   WHERE recipient = ? AND status = 'pending'
                     AND dispatch_state = 'leased'
                     AND dispatch_expires_at IS NOT NULL
                     AND dispatch_expires_at <= ?""",
                (recipient, now),
            ).fetchall()
        return [dict(row) for row in rows]

    def reclaim_agent_message_dispatch(
        self, message_id: int, dispatch_claim: str, now: Optional[float] = None,
    ) -> bool:
        """Reclaim one expired wake after its owner is confirmed gone."""
        now = time.time() if now is None else float(now)

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET dispatch_state = 'pending', dispatch_claim = NULL,
                       dispatch_claimed_at = NULL, dispatch_expires_at = NULL,
                       dispatch_owner_pid = NULL, dispatch_owner_started_at = NULL,
                       dispatch_next_attempt_at = ?
                   WHERE id = ? AND status = 'pending'
                     AND dispatch_state = 'leased' AND dispatch_claim = ?
                     AND dispatch_expires_at IS NOT NULL
                     AND dispatch_expires_at <= ?""",
                (now, int(message_id), str(dispatch_claim), now),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def mark_agent_message_dispatch_delivered(self, message_id: int, dispatch_claim: str) -> bool:
        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages SET dispatch_state = 'delivered',
                       dispatch_expires_at = NULL, dispatch_owner_pid = NULL,
                       dispatch_owner_started_at = NULL
                   WHERE id = ? AND status IN ('done', 'error')
                     AND dispatch_state = 'leased' AND dispatch_claim = ?""",
                (int(message_id), str(dispatch_claim)),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def renew_agent_message_dispatch(
        self, message_id: int, dispatch_claim: str, lease_seconds: float,
        now: Optional[float] = None,
    ) -> bool:
        """Extend only the matching live dispatch lease."""
        lease_seconds = float(lease_seconds)
        if lease_seconds <= 0 or lease_seconds > 86_400:
            raise ValueError("lease_seconds must be greater than 0 and at most 86400")
        now = time.time() if now is None else float(now)

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages SET dispatch_expires_at = ?
                   WHERE id = ? AND status IN ('pending', 'claimed')
                     AND dispatch_state = 'leased' AND dispatch_claim = ?""",
                (now + lease_seconds, int(message_id), str(dispatch_claim)),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def suspend_agent_message_dispatch(
        self, message_id: int, dispatch_claim: str, error_code: str,
        now: Optional[float] = None,
    ) -> bool:
        """Suspend one poison wake while preserving it for operator inspection."""
        now = time.time() if now is None else float(now)
        code = str(error_code or "attempt_limit")[:128]

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET dispatch_state = 'pending', dispatch_claim = NULL,
                       dispatch_claimed_at = NULL, dispatch_expires_at = NULL,
                       dispatch_owner_pid = NULL, dispatch_owner_started_at = NULL,
                       dispatch_suspended = 1, dispatch_suspended_at = ?,
                       dispatch_last_error = ?
                   WHERE id = ? AND status IN ('pending', 'claimed')
                     AND dispatch_state = 'leased' AND dispatch_claim = ?""",
                (now, code, int(message_id), str(dispatch_claim)),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def release_agent_message_dispatch(
        self, message_id: int, dispatch_claim: str, next_attempt_at: float,
        error_code: Optional[str] = None,
    ) -> bool:
        """Release the matching pending/claimed dispatch lease for later retry."""
        code = str(error_code or "retry")[:128]

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET dispatch_state = 'pending', dispatch_claim = NULL,
                       dispatch_claimed_at = NULL, dispatch_expires_at = NULL,
                       dispatch_owner_pid = NULL, dispatch_owner_started_at = NULL,
                       dispatch_next_attempt_at = ?, dispatch_last_error = ?
                   WHERE id = ? AND dispatch_state = 'leased' AND dispatch_claim = ?
                     AND status IN ('pending', 'claimed')""",
                (float(next_attempt_at), code, int(message_id), str(dispatch_claim)),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def get_agent_message_dispatch_metadata(self, message_id: int) -> Optional[Dict[str, Any]]:
        """Return dispatcher state only; deliberately never reads message content."""
        with self._read_ctx() as conn:
            row = conn.execute(
                """SELECT id, status, dispatch_state, dispatch_attempts,
                          dispatch_suspended, dispatch_suspended_at,
                          dispatch_last_error, dispatch_owner_pid,
                          dispatch_owner_started_at
                   FROM agent_messages WHERE id = ?""",
                (int(message_id),),
            ).fetchone()
        return dict(row) if row is not None else None

    def fetch_agent_inbox(
        self,
        recipient: str,
        statuses=("pending",),
        kind: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        recipient = self._normalize_agent_identity(recipient, "recipient")
        statuses = self._validate_agent_message_statuses(statuses)
        if kind is not None:
            kind = self._validate_agent_message_kind(kind)
        limit = int(limit)
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500")

        with self._read_ctx() as conn:
            expired = conn.execute(
                """SELECT 1 FROM agent_messages
                   WHERE recipient = ? AND status = 'claimed'
                     AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?
                   LIMIT 1""",
                (recipient, time.time()),
            ).fetchone()
        if expired is not None:
            self._reclaim_expired_agent_messages()
        placeholders = ",".join("?" for _ in statuses)
        sql = (
            "SELECT * FROM agent_messages WHERE recipient = ? "
            f"AND status IN ({placeholders})"
        )
        params: list[Any] = [recipient, *statuses]
        if kind is not None:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " ORDER BY created_at ASC, id ASC LIMIT ?"
        params.append(limit)
        with self._read_ctx() as conn:
            rows = conn.execute(sql, params).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item["payload"])
            result.append(item)
        return result

    def get_agent_message(
        self,
        message_id: int,
        recipient: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        params: list[Any] = [int(message_id)]
        sql = "SELECT * FROM agent_messages WHERE id = ?"
        if recipient is not None:
            recipient = self._normalize_agent_identity(recipient, "recipient")
            sql += " AND recipient = ?"
            params.append(recipient)
        with self._read_ctx() as conn:
            row = conn.execute(sql, params).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["payload"] = json.loads(item["payload"])
        return item

    def claim_agent_message(
        self,
        message_id: int,
        recipient: str,
        lease_seconds: float = 300,
    ) -> bool:
        recipient = self._normalize_agent_identity(recipient, "recipient")
        lease_seconds = float(lease_seconds)
        if lease_seconds <= 0 or lease_seconds > 86_400:
            raise ValueError("lease_seconds must be greater than 0 and at most 86400")
        now = time.time()
        expires_at = now + lease_seconds

        def _do(conn):
            conn.execute(
                """UPDATE agent_messages
                   SET status = 'pending', claimed_at = NULL, claimed_by = NULL,
                       claim_expires_at = NULL
                   WHERE id = ? AND status = 'claimed'
                     AND claim_expires_at IS NOT NULL
                     AND claim_expires_at <= ?""",
                (message_id, now),
            )
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET status = 'claimed', claimed_at = ?, claimed_by = ?,
                       claim_expires_at = ?
                   WHERE id = ? AND recipient = ? AND status = 'pending'""",
                (now, recipient, expires_at, message_id, recipient),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def renew_agent_message_claim(
        self,
        message_id: int,
        recipient: str,
        lease_seconds: float = 300,
    ) -> bool:
        recipient = self._normalize_agent_identity(recipient, "recipient")
        lease_seconds = float(lease_seconds)
        if lease_seconds <= 0 or lease_seconds > 86_400:
            raise ValueError("lease_seconds must be greater than 0 and at most 86400")
        now = time.time()

        def _do(conn):
            cursor = conn.execute(
                """UPDATE agent_messages SET claim_expires_at = ?
                   WHERE id = ? AND recipient = ? AND claimed_by = ?
                     AND status = 'claimed' AND claim_expires_at > ?""",
                (now + lease_seconds, message_id, recipient, recipient, now),
            )
            return cursor.rowcount == 1

        return self._execute_write(_do)

    def resolve_agent_message(
        self,
        message_id: int,
        recipient: str,
        status: str,
        reply_payload: Optional[Dict[str, Any]] = None,
        reply_kind: str = "reply",
        error_code: Optional[str] = None,
    ) -> Optional[int]:
        recipient = self._normalize_agent_identity(recipient, "recipient")
        status = str(status or "").strip().lower()
        if status not in self._AGENT_MESSAGE_RESOLUTION_STATUSES:
            raise ValueError("status must be 'done' or 'error'")
        reply_kind = self._validate_agent_message_kind(reply_kind)
        payload_json = (
            self._normalize_agent_message_payload(reply_payload)
            if reply_payload is not None
            else None
        )
        if error_code is not None:
            error_code = str(error_code).strip() or None
            if error_code and len(error_code) > 128:
                raise ValueError("error_code exceeds 128 characters")
        now = time.time()

        def _do(conn):
            row = conn.execute(
                """SELECT sender FROM agent_messages
                   WHERE id = ? AND recipient = ? AND claimed_by = ?
                     AND status = 'claimed' AND claim_expires_at > ?""",
                (message_id, recipient, recipient, now),
            ).fetchone()
            if row is None:
                raise ValueError("message is not claimed by recipient or claim expired")
            cursor = conn.execute(
                """UPDATE agent_messages
                   SET status = ?, resolved_at = ?, error_code = ?,
                       claim_expires_at = NULL
                   WHERE id = ? AND recipient = ? AND claimed_by = ?
                     AND status = 'claimed'""",
                (status, now, error_code, message_id, recipient, recipient),
            )
            if cursor.rowcount != 1:
                raise ValueError("message is not claimed by recipient")
            if payload_json is None:
                return None
            original_sender = row["sender"] if isinstance(row, sqlite3.Row) else row[0]
            reply = conn.execute(
                """INSERT INTO agent_messages
                   (sender, recipient, kind, payload, status, reply_to, created_at)
                   VALUES (?, ?, ?, ?, 'pending', ?, ?)""",
                (
                    recipient,
                    original_sender,
                    reply_kind,
                    payload_json,
                    message_id,
                    now,
                ),
            )
            return int(reply.lastrowid)

        return self._execute_write(_do)

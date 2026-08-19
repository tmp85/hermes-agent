"""Session-scoped attachment store for the API server.

Owns the bytes and the metadata for files an external client (Razorback and
friends) uploads against an *exact* canonical Hermes session.  The API server
handlers in ``gateway/platforms/api_server.py`` are the only caller; they do
the HTTP work and delegate every filesystem/SQLite decision here.

Design constraints this module enforces (ADR ``session-attachments``):

* **Profile-scoped, not client-scoped.**  Storage lives under the active
  ``HERMES_HOME`` — the same per-profile boundary ``state.db`` and
  ``response_store.db`` already use.  A second profile gets a second home and
  therefore a second store; there is no cross-profile lookup path at all.
* **No user-supplied path components.**  The on-disk layout is
  ``<home>/attachments/<safe-session>/<opaque-id>/<sanitized-name>``.  The
  session component is regex-validated and hash-substituted when it is not
  obviously safe; the opaque ID is server-minted; the name is sanitized.
  Authorization never depends on the path — it is a ``(session_id, id)``
  lookup in SQLite, so even a contrived directory collision cannot grant
  cross-session access.
* **Verify content, not claims.**  Every accepted file is checked against
  magic bytes (or a strict UTF-8 decode for text) while it streams.  A
  declared MIME that disagrees with the bytes is rejected.
* **Atomic, all-or-nothing.**  Files stream to a ``O_EXCL|O_NOFOLLOW`` temp
  file, get fsynced and hashed, then land via ``os.replace``.  Metadata rows
  for a whole request commit in one transaction; any failure removes every
  directory that request created.  Partial multi-file success is not a state
  this store can be in.
* **Opaque IDs out, never paths.**  ``as_public_dict`` is the only shape
  handlers return to clients and it has no filesystem field.
"""

from __future__ import annotations

import codecs
import hashlib
import logging
import os
import re
import secrets
import shutil
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Public limits — also what /v1/capabilities advertises
# ---------------------------------------------------------------------------

MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MiB per file
MAX_ATTACHMENTS_PER_TURN = 5
#: Per-file cap on how much text is injected into the model's turn.
MAX_TEXT_INJECTION_BYTES = 100 * 1024
#: Separate per-turn ceiling on total model-visible extracted text.
MAX_TURN_TEXT_INJECTION_BYTES = 256 * 1024

ACCEPTED_MIME_TYPES: tuple[str, ...] = (
    "image/jpeg",
    "image/png",
    "image/webp",
    "application/pdf",
    "text/plain",
    "text/markdown",
)

_TEXT_MIME_TYPES = frozenset({"text/plain", "text/markdown"})
_IMAGE_MIME_TYPES = frozenset({"image/jpeg", "image/png", "image/webp"})

#: Envelope for one multipart upload request: every file at its cap, plus
#: slack for multipart boundaries/headers.  The per-file and per-request byte
#: limits below are still enforced while streaming, so this only sizes the
#: outer guard — it does not widen what a single file may be.
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
MAX_UPLOAD_REQUEST_BYTES = (
    MAX_ATTACHMENT_BYTES * MAX_ATTACHMENTS_PER_TURN + MULTIPART_OVERHEAD_BYTES
)

_ATTACHMENT_ID_RE = re.compile(r"^att_[0-9a-f]{32}$")
_SAFE_SESSION_DIR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_UNSAFE_NAME_CHARS_RE = re.compile(r"[\x00-\x1f\x7f/\\:]")

_MAX_STORED_NAME_LEN = 128
_HEAD_SNIFF_BYTES = 64
_STREAM_CHUNK_BYTES = 64 * 1024


class AttachmentError(Exception):
    """A client-visible attachment failure with an ADR-defined code/status."""

    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _too_large(detail: str = "") -> AttachmentError:
    return AttachmentError(
        "attachment_too_large",
        detail or f"Attachment exceeds the {MAX_ATTACHMENT_BYTES}-byte per-file limit.",
        413,
    )


def _unsupported(detail: str) -> AttachmentError:
    return AttachmentError("unsupported_attachment_type", detail, 415)


def _invalid(detail: str) -> AttachmentError:
    return AttachmentError("attachment_invalid", detail, 422)


def _not_found() -> AttachmentError:
    # Deliberately identical for "no such ID" and "ID owned by another
    # session/profile": the response must not leak existence.
    return AttachmentError("attachment_not_found", "Attachment not found.", 404)


def _storage_failed(detail: str = "Attachment storage failed.") -> AttachmentError:
    return AttachmentError("attachment_storage_failed", detail, 507)


# ---------------------------------------------------------------------------
# Name / path safety
# ---------------------------------------------------------------------------


def sanitize_attachment_name(raw: Any) -> str:
    """Reduce a client-supplied filename to a safe, storable leaf name.

    Strips directory components and control characters, refuses ``.``/``..``
    and leading dots (no dotfiles), and bounds the length.  Never returns an
    empty string — unusable input becomes ``"file"``.
    """
    candidate = "" if raw is None else str(raw)
    # Take the last segment under either separator before doing anything else,
    # so "../../etc/passwd" and "C:\\windows\\x" both collapse to a leaf.
    candidate = candidate.replace("\\", "/").split("/")[-1]
    candidate = _UNSAFE_NAME_CHARS_RE.sub("_", candidate).strip()
    candidate = candidate.lstrip(".").strip()
    if not candidate or candidate in {".", ".."}:
        return "file"
    if len(candidate) > _MAX_STORED_NAME_LEN:
        root, dot, ext = candidate.rpartition(".")
        if dot and 0 < len(ext) <= 16:
            keep = _MAX_STORED_NAME_LEN - len(ext) - 1
            candidate = f"{root[:keep]}.{ext}"
        else:
            candidate = candidate[:_MAX_STORED_NAME_LEN]
    return candidate or "file"


def safe_session_dirname(session_id: str) -> str:
    """Return a filesystem-safe directory component for ``session_id``.

    Ordinary Hermes session IDs pass the allowlist and stay human-readable in
    the store.  Anything else (separators, traversal, unicode, over-long) is
    replaced by a digest so no client-controlled string ever reaches the
    filesystem verbatim.
    """
    text = str(session_id or "")
    if _SAFE_SESSION_DIR_RE.match(text) and text not in {".", ".."}:
        return text
    return "h_" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:40]


def new_attachment_id() -> str:
    return "att_" + secrets.token_hex(16)


def is_attachment_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_ATTACHMENT_ID_RE.match(value))


def _mkdir_secure(path: Path) -> None:
    """Create ``path`` 0700 if missing, refusing to accept a symlink for it."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    if os.path.islink(path) or not os.path.isdir(path):
        raise _storage_failed("Attachment storage path is not a directory.")


def _normalize_declared_mime(raw: Any) -> Optional[str]:
    """Lowercase a Content-Type, drop parameters, treat generic bytes as absent."""
    if not raw:
        return None
    value = str(raw).split(";", 1)[0].strip().lower()
    if not value or value == "application/octet-stream":
        return None
    return value


def sniff_content_family(head: bytes) -> Optional[str]:
    """Classify ``head`` by magic bytes.

    Returns an exact MIME for binary families, ``"text"`` for "no binary
    signature matched, decide by decoding", or ``None`` for a signature we
    explicitly refuse.
    """
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    return "text"


def kind_for_mime(mime: str) -> str:
    if mime in _IMAGE_MIME_TYPES:
        return "image"
    if mime in _TEXT_MIME_TYPES:
        return "text"
    return "document"


# ---------------------------------------------------------------------------
# Streaming writer
# ---------------------------------------------------------------------------


class StagedAttachment:
    """One in-flight upload: streams to a temp file under its own opaque dir.

    The caller pushes chunks with :meth:`write` (byte cap and UTF-8 validity
    are enforced as they arrive, so an oversized or non-text "text" file is
    rejected without ever being fully stored) and then calls :meth:`finalize`
    or :meth:`abort`.  Both are idempotent-safe to call once.
    """

    def __init__(
        self,
        *,
        root: Path,
        session_id: str,
        filename: Any,
        declared_mime: Any,
    ) -> None:
        self.attachment_id = new_attachment_id()
        self.session_id = session_id
        self.name = sanitize_attachment_name(filename)
        self._declared = _normalize_declared_mime(declared_mime)
        if self._declared is not None and self._declared not in ACCEPTED_MIME_TYPES:
            raise _unsupported(
                f"Attachment type {self._declared!r} is not accepted. "
                f"Accepted types: {', '.join(ACCEPTED_MIME_TYPES)}."
            )

        self._root = root
        session_dir = root / safe_session_dirname(session_id)
        _mkdir_secure(root)
        _mkdir_secure(session_dir)
        self._dir = session_dir / self.attachment_id
        try:
            os.mkdir(self._dir, 0o700)
        except FileExistsError as exc:  # pragma: no cover - 128-bit collision
            raise _storage_failed("Attachment ID collision.") from exc
        self._dir_created = True

        tmp_path = self._dir / f".tmp-{secrets.token_hex(8)}"
        try:
            fd = os.open(
                tmp_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
        except OSError as exc:
            self.abort()
            raise _storage_failed("Could not open attachment temp file.") from exc
        self._tmp_path = tmp_path
        self._fh = os.fdopen(fd, "wb")
        self._closed = False

        self._size = 0
        self._head = b""
        self._hasher = hashlib.sha256()
        self._decoder = codecs.getincrementaldecoder("utf-8")()
        self._text_ok = True

    # -- streaming ------------------------------------------------------

    def write(self, chunk: bytes) -> None:
        if not chunk:
            return
        if self._closed:
            raise _storage_failed("Attachment write after finalize.")
        self._size += len(chunk)
        if self._size > MAX_ATTACHMENT_BYTES:
            raise _too_large()
        if len(self._head) < _HEAD_SNIFF_BYTES:
            self._head += chunk[: _HEAD_SNIFF_BYTES - len(self._head)]
        self._hasher.update(chunk)
        if self._text_ok:
            # Track UTF-8 validity incrementally so a text/* claim can be
            # refuted mid-stream instead of after buffering the whole file.
            if b"\x00" in chunk:
                self._text_ok = False
            else:
                try:
                    self._decoder.decode(chunk)
                except UnicodeDecodeError:
                    self._text_ok = False
        try:
            self._fh.write(chunk)
        except OSError as exc:
            raise _storage_failed("Could not write attachment bytes.") from exc

    # -- completion -----------------------------------------------------

    def _resolve_mime(self) -> str:
        family = sniff_content_family(self._head)
        if family == "text":
            if self._text_ok:
                try:
                    self._decoder.decode(b"", final=True)
                except UnicodeDecodeError:
                    self._text_ok = False
            if not self._text_ok:
                raise _unsupported(
                    "Attachment content did not match any accepted type "
                    "(not JPEG/PNG/WebP/PDF, and not valid UTF-8 text)."
                )
            if self._declared in _TEXT_MIME_TYPES:
                return self._declared
            if self._declared is not None:
                raise _invalid(
                    f"Attachment declared {self._declared!r} but its bytes are UTF-8 text."
                )
            lowered = self.name.lower()
            return (
                "text/markdown"
                if lowered.endswith((".md", ".markdown"))
                else "text/plain"
            )

        # Binary family with a recognized signature.
        if self._declared is not None and self._declared != family:
            raise _invalid(
                f"Attachment declared {self._declared!r} but its bytes are {family!r}."
            )
        return family

    def finalize(self) -> Dict[str, Any]:
        """fsync, verify the content type, atomically publish, return metadata."""
        if self._closed:
            raise _storage_failed("Attachment already finalized.")
        try:
            self._fh.flush()
            os.fsync(self._fh.fileno())
        except OSError as exc:
            raise _storage_failed("Could not flush attachment bytes.") from exc
        finally:
            self._fh.close()
            self._closed = True

        if self._size <= 0:
            raise _invalid("Attachment is empty.")

        mime = self._resolve_mime()

        final_path = self._dir / self.name
        if os.path.lexists(final_path):  # pragma: no cover - fresh opaque dir
            raise _storage_failed("Attachment destination already exists.")
        try:
            os.replace(self._tmp_path, final_path)
        except OSError as exc:
            raise _storage_failed("Could not publish attachment bytes.") from exc

        st = os.lstat(final_path)
        if not stat.S_ISREG(st.st_mode):  # pragma: no cover - defensive
            raise _storage_failed("Attachment destination is not a regular file.")

        rel_path = str(
            Path(safe_session_dirname(self.session_id)) / self.attachment_id / self.name
        )
        return {
            "id": self.attachment_id,
            "session_id": self.session_id,
            "name": self.name,
            "mime_type": mime,
            "size": self._size,
            "sha256": self._hasher.hexdigest(),
            "kind": kind_for_mime(mime),
            "status": "ready",
            "rel_path": rel_path,
            "created_at": time.time(),
        }

    def abort(self) -> None:
        """Remove everything this staging created.  Never raises."""
        fh = getattr(self, "_fh", None)
        if fh is not None and not self._closed:
            try:
                fh.close()
            except OSError:
                pass
            self._closed = True
        if getattr(self, "_dir_created", False):
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir_created = False


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------


def as_public_dict(row: Dict[str, Any]) -> Dict[str, Any]:
    """Client-visible attachment metadata.  Never includes a filesystem path."""
    return {
        "id": row["id"],
        "session_id": row["session_id"],
        "name": row["name"],
        "mime_type": row["mime_type"],
        "size": int(row["size"]),
        "sha256": row["sha256"],
        "kind": row["kind"],
        "created_at": int(row["created_at"]),
    }


class SessionAttachmentStore:
    """SQLite metadata + private byte storage for one Hermes profile home."""

    def __init__(self, home: Path, db_path: Optional[Path] = None) -> None:
        self.home = Path(home)
        self.root = self.home / "attachments"
        self._db_path = Path(db_path) if db_path is not None else self.home / "attachments.db"
        self._lock = threading.Lock()

        _mkdir_secure(self.root)
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # Same WAL-with-fallback treatment state.db/response_store.db get, so a
        # NFS/SMB/FUSE-mounted HERMES_HOME degrades instead of failing.
        try:
            from hermes_state import apply_wal_with_fallback

            apply_wal_with_fallback(self._conn, db_label="attachments.db")
        except Exception:  # pragma: no cover - helper is always present in-tree
            logger.debug("WAL fallback helper unavailable for attachments.db", exc_info=True)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                name TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ready',
                rel_path TEXT NOT NULL,
                created_at REAL NOT NULL
            )"""
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_attachments_session ON attachments(session_id)"
        )
        self._conn.commit()
        self._tighten_permissions()

    def _tighten_permissions(self) -> None:
        for candidate in (
            self._db_path,
            Path(f"{self._db_path}-wal"),
            Path(f"{self._db_path}-shm"),
        ):
            try:
                if candidate.exists():
                    candidate.chmod(0o600)
            except OSError:
                logger.debug("Could not restrict %s permissions", candidate.name, exc_info=True)

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:  # pragma: no cover
            pass

    # -- writes ---------------------------------------------------------

    def stage(self, session_id: str, *, filename: Any, declared_mime: Any) -> StagedAttachment:
        return StagedAttachment(
            root=self.root,
            session_id=session_id,
            filename=filename,
            declared_mime=declared_mime,
        )

    def commit_batch(self, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Insert a whole request's metadata in one transaction.

        Either every row lands or none does — the ADR forbids partial
        multi-file success.
        """
        if not rows:
            return []
        with self._lock:
            try:
                with self._conn:
                    self._conn.executemany(
                        """INSERT INTO attachments (
                            id, session_id, name, mime_type, size, sha256,
                            kind, status, rel_path, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        [
                            (
                                r["id"],
                                r["session_id"],
                                r["name"],
                                r["mime_type"],
                                int(r["size"]),
                                r["sha256"],
                                r["kind"],
                                r.get("status", "ready"),
                                r["rel_path"],
                                float(r["created_at"]),
                            )
                            for r in rows
                        ],
                    )
            except sqlite3.Error as exc:
                raise _storage_failed("Could not record attachment metadata.") from exc
        return [as_public_dict(r) for r in rows]

    # -- reads ----------------------------------------------------------

    def get_row(self, session_id: str, attachment_id: Any) -> Optional[Dict[str, Any]]:
        """Exact-session lookup.  Returns None for unknown *or* foreign IDs."""
        if not is_attachment_id(attachment_id):
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM attachments WHERE id = ? AND session_id = ?",
                (attachment_id, str(session_id)),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_for_session(self, session_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM attachments WHERE session_id = ? ORDER BY created_at ASC, id ASC",
                (str(session_id),),
            ).fetchall()
        return [dict(r) for r in rows]

    def resolve_for_turn(self, session_id: str, ids: Iterable[Any]) -> List[Dict[str, Any]]:
        """Validate a turn's ``attachment_ids`` atomically.

        Raises on the first problem so no agent execution happens with a
        partially-valid list.
        """
        id_list = list(ids)
        if len(id_list) > MAX_ATTACHMENTS_PER_TURN:
            raise AttachmentError(
                "too_many_attachments",
                f"At most {MAX_ATTACHMENTS_PER_TURN} attachments may be referenced per turn.",
                400,
            )
        seen: set[str] = set()
        resolved: List[Dict[str, Any]] = []
        for raw in id_list:
            if not is_attachment_id(raw):
                raise _not_found()
            if raw in seen:
                raise _invalid(f"Attachment {raw} referenced more than once in one turn.")
            seen.add(raw)
            row = self.get_row(session_id, raw)
            if row is None:
                raise _not_found()
            if row.get("status") != "ready":
                raise AttachmentError(
                    "attachment_not_ready",
                    f"Attachment {raw} is not ready.",
                    409,
                )
            resolved.append(row)
        return resolved

    def content_path(self, row: Dict[str, Any]) -> Path:
        """Resolve a row's bytes, refusing anything that escaped the root."""
        root_real = os.path.realpath(self.root)
        candidate = self.root / row["rel_path"]
        if os.path.commonpath([root_real, os.path.realpath(candidate)]) != root_real:
            raise _storage_failed("Attachment path escaped the store root.")
        try:
            st = os.lstat(candidate)
        except OSError:
            raise _not_found()
        if not stat.S_ISREG(st.st_mode):
            # A symlink (or anything else) standing in for the bytes is a
            # tampered store, not a servable attachment.
            raise _storage_failed("Attachment content is not a regular file.")
        return candidate

    def read_text_prefix(self, row: Dict[str, Any], limit: int) -> tuple[str, bool]:
        """Read up to ``limit`` bytes of a text attachment.

        Deliberately not named ``read_text``: the gateway's UTF-8 guard
        (``tests/gateway/test_gateway_utf8_encoding.py``) flags any
        ``.read_text(...)`` call without an ``encoding=`` kwarg, and this is
        not ``Path.read_text`` — a distinct name keeps that guard meaningful
        instead of teaching it to ignore a real pattern.

        Returns ``(text, truncated)``.  Decoding is lossy-safe at the cut
        point: a limit landing mid-codepoint drops the partial character
        rather than raising.
        """
        path = self.content_path(row)
        with open(path, "rb") as fh:
            data = fh.read(limit + 1)
        truncated = len(data) > limit
        if truncated:
            data = data[:limit]
        return data.decode("utf-8", "ignore"), truncated

    def read_bytes(self, row: Dict[str, Any]) -> bytes:
        return self.content_path(row).read_bytes()

    # -- deletes --------------------------------------------------------

    def delete(self, session_id: str, attachment_id: Any) -> bool:
        """Remove one attachment's bytes and metadata.  Idempotent-ish: False
        when the exact-session row does not exist."""
        row = self.get_row(session_id, attachment_id)
        if row is None:
            return False
        self._remove_dir_for(row)
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "DELETE FROM attachments WHERE id = ? AND session_id = ?",
                    (row["id"], str(session_id)),
                )
        return True

    def delete_session(self, session_id: str) -> Dict[str, Any]:
        """Cascade-delete every attachment owned by ``session_id``.

        Returns a receipt so a caller can surface partial byte-removal
        failures instead of silently reporting success.
        """
        rows = self.list_for_session(session_id)
        failed: List[str] = []
        for row in rows:
            if not self._remove_dir_for(row):
                failed.append(row["id"])
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "DELETE FROM attachments WHERE session_id = ?", (str(session_id),)
                )
        session_dir = self.root / safe_session_dirname(session_id)
        if not os.path.islink(session_dir):
            shutil.rmtree(session_dir, ignore_errors=True)
        return {
            "requested": len(rows),
            "deleted": len(rows) - len(failed),
            "bytes_removal_failed": failed,
        }

    def _remove_dir_for(self, row: Dict[str, Any]) -> bool:
        """Delete the opaque directory holding one attachment's bytes."""
        rel = Path(row["rel_path"])
        # rel is server-minted (<safe-session>/<opaque-id>/<name>); its parent
        # is the opaque directory.  Re-validate containment anyway — a
        # tampered metadata row must not be able to steer an rmtree.
        target = (self.root / rel).parent
        root_real = os.path.realpath(self.root)
        try:
            if os.path.commonpath([root_real, os.path.realpath(target)]) != root_real:
                logger.warning("Refusing to remove attachment dir outside the store root")
                return False
            if os.path.islink(target):
                logger.warning("Refusing to remove a symlinked attachment dir")
                return False
            shutil.rmtree(target, ignore_errors=False)
        except FileNotFoundError:
            return True
        except (OSError, ValueError):
            logger.warning("Could not remove attachment bytes for %s", row.get("id"))
            return False
        return True

    # -- capability -----------------------------------------------------

    @staticmethod
    def capability() -> Dict[str, Any]:
        return {
            "session_scoped": True,
            "upload": "/api/sessions/{session_id}/attachments",
            "list": "/api/sessions/{session_id}/attachments",
            "download": "/api/sessions/{session_id}/attachments/{attachment_id}/content",
            "delete": "/api/sessions/{session_id}/attachments/{attachment_id}",
            "max_files_per_turn": MAX_ATTACHMENTS_PER_TURN,
            "max_bytes_per_file": MAX_ATTACHMENT_BYTES,
            "max_text_injection_bytes": MAX_TEXT_INJECTION_BYTES,
            "accepted_mime_types": list(ACCEPTED_MIME_TYPES),
            "agent_visible": {
                "image": "native_multimodal",
                "text": "bounded_text_injection",
                "document": "metadata_only",
            },
        }

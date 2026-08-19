"""Profile-authorized handlers for the shared Hermes agent message bus."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

import hermes_constants
from hermes_state import SessionDB

_DIRECT_SEND_KINDS = frozenset({"task", "request"})
_DECISION_KINDS = frozenset({"approval", "denial"})


def _result(**values: Any) -> str:
    return json.dumps(values, ensure_ascii=False, separators=(",", ":"))


def _error(message: str, error_code: str) -> str:
    return _result(ok=False, error=message, error_code=error_code)


def _canonical_profile(value: Any) -> str:
    from hermes_cli.profiles import normalize_profile_name, validate_profile_name

    profile = normalize_profile_name(str(value or ""))
    validate_profile_name(profile)
    return profile


def _active_profile() -> str:
    value = ""
    try:
        from gateway.session_context import get_session_env

        value = get_session_env("HERMES_SESSION_PROFILE", "")
    except Exception:
        value = ""
    if not value:
        value = os.environ.get("HERMES_PROFILE", "")
    if value:
        return _canonical_profile(value)
    from hermes_cli.profiles import get_active_profile_name

    profile = get_active_profile_name() or "default"
    if profile == "custom":
        raise ValueError("custom HERMES_HOME has no canonical profile identity")
    return _canonical_profile(profile)


def _root_policy() -> dict[str, Any]:
    from hermes_cli.config import read_user_config_raw

    root = hermes_constants.get_default_hermes_root()
    config = read_user_config_raw(root / "config.yaml")
    policy = config.get("agent_bus") if isinstance(config, dict) else None
    if not isinstance(policy, dict):
        return {}
    return policy


def _policy_context() -> tuple[str, dict[str, Any]]:
    try:
        profile = _active_profile()
    except (TypeError, ValueError):
        raise PermissionError("invalid_profile_identity")
    policy = _root_policy()
    if policy.get("enabled") is not True:
        raise PermissionError("agent_bus_disabled")
    routes = policy.get("routes")
    if not isinstance(routes, dict):
        raise PermissionError("agent_bus_policy_invalid")
    return profile, policy


def _allowed_recipients(profile: str, policy: dict[str, Any]) -> set[str]:
    raw = (policy.get("routes") or {}).get(profile, [])
    if not isinstance(raw, list):
        raise PermissionError("agent_bus_policy_invalid")
    recipients: set[str] = set()
    for value in raw:
        try:
            recipients.add(_canonical_profile(value))
        except (TypeError, ValueError):
            raise PermissionError("agent_bus_policy_invalid")
    return recipients


def _approval_authorities(policy: dict[str, Any]) -> set[str]:
    raw = policy.get("approval_authorities", [])
    if not isinstance(raw, list):
        raise PermissionError("agent_bus_policy_invalid")
    authorities: set[str] = set()
    for value in raw:
        try:
            authorities.add(_canonical_profile(value))
        except (TypeError, ValueError):
            raise PermissionError("agent_bus_policy_invalid")
    return authorities


@contextmanager
def _shared_db() -> Iterator[SessionDB]:
    db = SessionDB(db_path=hermes_constants.get_default_hermes_root() / "state.db")
    try:
        yield db
    finally:
        db.close()


def _permission_error(exc: PermissionError) -> str:
    code = str(exc) or "agent_bus_denied"
    messages = {
        "agent_bus_disabled": "Shared agent messaging is disabled by root policy.",
        "agent_bus_policy_invalid": "Shared agent messaging policy is invalid.",
        "invalid_profile_identity": "The active session has no canonical profile identity.",
        "route_denied": "The root routing policy does not allow this recipient.",
        "approval_authority_required": "The active profile cannot issue approval decisions.",
    }
    return _error(messages.get(code, "Shared agent messaging was denied."), code)


def handle_send(args: dict, **_: Any) -> str:
    try:
        sender, policy = _policy_context()
        recipient = _canonical_profile(args.get("recipient"))
        if recipient not in _allowed_recipients(sender, policy):
            raise PermissionError("route_denied")
        kind = str(args.get("kind") or "task").strip().lower()
        if kind not in _DIRECT_SEND_KINDS:
            return _error(
                "Direct sends support only task or request; decisions are replies.",
                "invalid_kind",
            )
        with _shared_db() as db:
            message_id = db.send_agent_message(
                sender=sender,
                recipient=recipient,
                payload=args.get("payload"),
                kind=kind,
                reply_to=args.get("reply_to"),
                dedupe_key=args.get("dedupe_key"),
            )
        return _result(ok=True, message_id=message_id, sender=sender, recipient=recipient)
    except PermissionError as exc:
        return _permission_error(exc)
    except (TypeError, ValueError) as exc:
        return _error(str(exc), "invalid_request")
    except Exception:
        return _error("Shared agent message could not be stored.", "storage_error")


def handle_inbox(args: dict, **_: Any) -> str:
    try:
        recipient, _policy = _policy_context()
        statuses = args.get("statuses", ["pending"])
        with _shared_db() as db:
            messages = db.fetch_agent_inbox(
                recipient=recipient,
                statuses=statuses,
                kind=args.get("kind"),
                limit=args.get("limit", 100),
            )
        return _result(ok=True, recipient=recipient, messages=messages)
    except PermissionError as exc:
        return _permission_error(exc)
    except (TypeError, ValueError) as exc:
        return _error(str(exc), "invalid_request")
    except Exception:
        return _error("Shared agent inbox could not be read.", "storage_error")


def handle_claim(args: dict, **_: Any) -> str:
    try:
        recipient, _policy = _policy_context()
        with _shared_db() as db:
            claimed = db.claim_agent_message(
                int(args.get("message_id")),
                recipient=recipient,
                lease_seconds=args.get("lease_seconds", 300),
            )
        return _result(ok=True, message_id=int(args.get("message_id")), claimed=claimed)
    except PermissionError as exc:
        return _permission_error(exc)
    except (TypeError, ValueError) as exc:
        return _error(str(exc), "invalid_request")
    except Exception:
        return _error("Shared agent message could not be claimed.", "storage_error")


def handle_renew(args: dict, **_: Any) -> str:
    try:
        recipient, _policy = _policy_context()
        with _shared_db() as db:
            renewed = db.renew_agent_message_claim(
                int(args.get("message_id")),
                recipient=recipient,
                lease_seconds=args.get("lease_seconds", 300),
            )
        return _result(ok=True, message_id=int(args.get("message_id")), renewed=renewed)
    except PermissionError as exc:
        return _permission_error(exc)
    except (TypeError, ValueError) as exc:
        return _error(str(exc), "invalid_request")
    except Exception:
        return _error("Shared agent message claim could not be renewed.", "storage_error")


def handle_resolve(args: dict, **_: Any) -> str:
    try:
        recipient, policy = _policy_context()
        message_id = int(args.get("message_id"))
        reply_kind = str(args.get("reply_kind") or "reply").strip().lower()
        with _shared_db() as db:
            message = db.get_agent_message(message_id, recipient=recipient)
            if message is None:
                return _error("Message is not addressed to this profile.", "message_not_found")
            if reply_kind in _DECISION_KINDS:
                if recipient not in _approval_authorities(policy):
                    raise PermissionError("approval_authority_required")
                if message["kind"] != "request":
                    return _error(
                        "Approval decisions may answer request messages only.",
                        "invalid_decision_target",
                    )
                reply_payload = args.get("reply_payload")
                expected_decision = "approve" if reply_kind == "approval" else "deny"
                if (
                    not isinstance(reply_payload, dict)
                    or reply_payload.get("decision") != expected_decision
                ):
                    return _error(
                        f"{reply_kind} replies require decision={expected_decision!r}.",
                        "invalid_decision_payload",
                    )
            reply_id = db.resolve_agent_message(
                message_id,
                recipient=recipient,
                status=args.get("status"),
                reply_payload=args.get("reply_payload"),
                reply_kind=reply_kind,
                error_code=args.get("error_code"),
            )
        return _result(ok=True, message_id=message_id, reply_id=reply_id)
    except PermissionError as exc:
        return _permission_error(exc)
    except (TypeError, ValueError) as exc:
        return _error(str(exc), "invalid_request")
    except Exception:
        return _error("Shared agent message could not be resolved.", "storage_error")


def handle_dispatch_complete(args: dict, **kwargs: Any) -> str:
    """Resolve wake work without exposing approval/denial authority."""
    reply_kind = str(args.get("reply_kind") or "reply").strip().lower()
    if reply_kind in _DECISION_KINDS:
        return _error(
            "Wake dispatch sessions cannot issue approval decisions.",
            "dispatch_decision_forbidden",
        )
    if reply_kind != "reply":
        return _error(
            "Wake dispatch sessions may create ordinary replies only.",
            "dispatch_reply_kind_forbidden",
        )
    return handle_resolve(args, **kwargs)


SEND_SCHEMA = {
    "name": "agent_message_send",
    "description": (
        "Send an authorized task or permission request to another Hermes profile "
        "on this installation. Sender identity is derived from the active session."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "recipient": {"type": "string"},
            "kind": {"type": "string", "enum": ["task", "request"], "default": "task"},
            "payload": {"type": "object"},
            "reply_to": {"type": "integer"},
            "dedupe_key": {
                "type": "string",
                "description": "Optional sender-scoped idempotency key for safe retries.",
            },
        },
        "required": ["recipient", "payload"],
    },
}

INBOX_SCHEMA = {
    "name": "agent_message_inbox",
    "description": "Fetch messages addressed to the active Hermes profile, oldest first.",
    "parameters": {
        "type": "object",
        "properties": {
            "statuses": {
                "type": "array",
                "items": {"type": "string", "enum": ["pending", "claimed", "done", "error"]},
                "default": ["pending"],
            },
            "kind": {
                "type": "string",
                "enum": ["task", "request", "reply", "approval", "denial"],
            },
            "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
        },
    },
}

CLAIM_SCHEMA = {
    "name": "agent_message_claim",
    "description": "Atomically claim one pending message addressed to the active profile.",
    "parameters": {
        "type": "object",
        "properties": {
            "message_id": {"type": "integer"},
            "lease_seconds": {"type": "number", "minimum": 1, "maximum": 86400, "default": 300},
        },
        "required": ["message_id"],
    },
}

RENEW_SCHEMA = {
    "name": "agent_message_renew",
    "description": "Renew the active profile's unexpired claim lease on one message.",
    "parameters": CLAIM_SCHEMA["parameters"],
}

RESOLVE_SCHEMA = {
    "name": "agent_message_resolve",
    "description": (
        "Resolve a message claimed by the active profile and optionally create an "
        "atomic correlated reply. Approval/denial replies require root authority."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "message_id": {"type": "integer"},
            "status": {"type": "string", "enum": ["done", "error"]},
            "reply_payload": {"type": "object"},
            "reply_kind": {
                "type": "string",
                "enum": ["reply", "approval", "denial"],
                "default": "reply",
            },
            "error_code": {"type": "string"},
        },
        "required": ["message_id", "status"],
    },
}

DISPATCH_INBOX_SCHEMA = {**INBOX_SCHEMA, "name": "agent_dispatch_inbox"}
DISPATCH_CLAIM_SCHEMA = {**CLAIM_SCHEMA, "name": "agent_dispatch_claim"}
DISPATCH_RENEW_SCHEMA = {**RENEW_SCHEMA, "name": "agent_dispatch_renew"}
DISPATCH_COMPLETE_SCHEMA = {
    "name": "agent_dispatch_complete",
    "description": (
        "Complete claimed wake work with done/error and an optional ordinary reply. "
        "Approval and denial decisions are forbidden."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "message_id": {"type": "integer"},
            "status": {"type": "string", "enum": ["done", "error"]},
            "reply_payload": {"type": "object"},
            "reply_kind": {"type": "string", "enum": ["reply"], "default": "reply"},
            "error_code": {"type": "string"},
        },
        "required": ["message_id", "status"],
    },
}

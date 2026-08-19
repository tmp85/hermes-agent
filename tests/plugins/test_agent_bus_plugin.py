"""Tests for the opt-in shared agent bus plugin."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from gateway.session_context import clear_session_vars, set_session_vars


@pytest.fixture()
def instance_root(tmp_path, monkeypatch):
    root = tmp_path / ".hermes"
    profile_home = root / "profiles" / "sophie"
    profile_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.setattr(
        "hermes_constants.get_default_hermes_root", lambda: root
    )
    return root


def _write_policy(root: Path, policy: dict) -> None:
    (root / "config.yaml").write_text(
        yaml.safe_dump({"agent_bus": policy}), encoding="utf-8"
    )


def _call(handler, args):
    result = json.loads(handler(args))
    assert isinstance(result, dict)
    return result


def test_dispatch_toolset_excludes_send_and_rejects_policy_decisions():
    from plugins import agent_bus
    from plugins.agent_bus import tools

    registrations = []

    class Context:
        def register_tool(self, **kwargs):
            registrations.append(kwargs)

    agent_bus.register(Context())
    dispatch_names = {
        entry["name"] for entry in registrations
        if entry["toolset"] == "agent_bus_dispatch"
    }
    assert dispatch_names == {
        "agent_dispatch_inbox",
        "agent_dispatch_claim",
        "agent_dispatch_renew",
        "agent_dispatch_complete",
    }
    denied = _call(tools.handle_dispatch_complete, {
        "message_id": 1,
        "status": "done",
        "reply_kind": "approval",
        "reply_payload": {"decision": "approve"},
    })
    assert denied == {
        "ok": False,
        "error": "Wake dispatch sessions cannot issue approval decisions.",
        "error_code": "dispatch_decision_forbidden",
    }
    for reply_kind in ("task", "request"):
        denied = _call(tools.handle_dispatch_complete, {
            "message_id": 1,
            "status": "done",
            "reply_kind": reply_kind,
            "reply_payload": {"forged": True},
        })
        assert denied == {
            "ok": False,
            "error": "Wake dispatch sessions may create ordinary replies only.",
            "error_code": "dispatch_reply_kind_forbidden",
        }


def test_profile_context_derives_sender_and_uses_shared_root_db(instance_root):
    _write_policy(
        instance_root,
        {
            "enabled": True,
            "routes": {"sophie": ["sam"]},
            "approval_authorities": [],
        },
    )
    tokens = set_session_vars(profile="sophie")
    try:
        from plugins.agent_bus import tools

        sent = _call(
            tools.handle_send,
            {"recipient": "sam", "kind": "task", "payload": {"task": "x"}},
        )
    finally:
        clear_session_vars(tokens)

    assert sent["ok"] is True
    from hermes_state import SessionDB

    shared = SessionDB(db_path=instance_root / "state.db")
    try:
        row = shared.fetch_agent_inbox("sam")[0]
    finally:
        shared.close()
    assert row["sender"] == "sophie"
    assert not (instance_root / "profiles" / "sophie" / "state.db").exists()


def test_unallowlisted_route_fails_closed(instance_root):
    _write_policy(
        instance_root,
        {"enabled": True, "routes": {"sophie": ["sam"]}},
    )
    tokens = set_session_vars(profile="sophie")
    try:
        from plugins.agent_bus import tools

        denied = _call(
            tools.handle_send,
            {"recipient": "coal", "kind": "task", "payload": {"task": "x"}},
        )
    finally:
        clear_session_vars(tokens)
    assert denied["ok"] is False
    assert denied["error_code"] == "route_denied"


def test_send_surface_cannot_spoof_sender(instance_root):
    _write_policy(
        instance_root,
        {"enabled": True, "routes": {"sophie": ["sam"]}},
    )
    tokens = set_session_vars(profile="sophie")
    try:
        from plugins.agent_bus import tools

        sent = _call(
            tools.handle_send,
            {
                "sender": "tycho",
                "recipient": "sam",
                "kind": "task",
                "payload": {"task": "x"},
            },
        )
    finally:
        clear_session_vars(tokens)

    from hermes_state import SessionDB

    shared = SessionDB(db_path=instance_root / "state.db")
    try:
        assert shared.fetch_agent_inbox("sam")[0]["sender"] == "sophie"
    finally:
        shared.close()
    assert sent["ok"] is True


def test_inbox_claim_and_reply_are_scoped_to_active_profile(instance_root):
    _write_policy(
        instance_root,
        {
            "enabled": True,
            "routes": {"sophie": ["sam"], "sam": ["sophie"]},
        },
    )
    from plugins.agent_bus import tools

    sophie_tokens = set_session_vars(profile="sophie")
    try:
        sent = _call(
            tools.handle_send,
            {"recipient": "sam", "payload": {"task": "x"}},
        )
    finally:
        clear_session_vars(sophie_tokens)

    sam_tokens = set_session_vars(profile="sam")
    try:
        inbox = _call(tools.handle_inbox, {})
        assert inbox["messages"][0]["id"] == sent["message_id"]
        claimed = _call(
            tools.handle_claim, {"message_id": sent["message_id"]}
        )
        assert claimed["claimed"] is True
        resolved = _call(
            tools.handle_resolve,
            {
                "message_id": sent["message_id"],
                "status": "done",
                "reply_payload": {"ok": True},
            },
        )
        assert isinstance(resolved["reply_id"], int)
    finally:
        clear_session_vars(sam_tokens)

    sophie_tokens = set_session_vars(profile="sophie")
    try:
        replies = _call(tools.handle_inbox, {})
    finally:
        clear_session_vars(sophie_tokens)
    assert replies["messages"][0]["reply_to"] == sent["message_id"]


def test_approval_reply_requires_root_authority_and_request_kind(instance_root):
    _write_policy(
        instance_root,
        {
            "enabled": True,
            "routes": {"sophie": ["tycho"]},
            "approval_authorities": [],
        },
    )
    from plugins.agent_bus import tools

    tokens = set_session_vars(profile="sophie")
    try:
        sent = _call(
            tools.handle_send,
            {
                "recipient": "tycho",
                "kind": "request",
                "payload": {"action": "deploy"},
            },
        )
    finally:
        clear_session_vars(tokens)

    tokens = set_session_vars(profile="tycho")
    try:
        assert _call(
            tools.handle_claim, {"message_id": sent["message_id"]}
        )["claimed"]
        denied = _call(
            tools.handle_resolve,
            {
                "message_id": sent["message_id"],
                "status": "done",
                "reply_kind": "approval",
                "reply_payload": {"decision": "approve", "reason": "safe"},
            },
        )
    finally:
        clear_session_vars(tokens)
    assert denied["ok"] is False
    assert denied["error_code"] == "approval_authority_required"


def test_authorized_approval_requires_matching_decision_payload(instance_root):
    _write_policy(
        instance_root,
        {
            "enabled": True,
            "routes": {"sophie": ["default"]},
            "approval_authorities": ["default"],
        },
    )
    from plugins.agent_bus import tools

    tokens = set_session_vars(profile="sophie")
    try:
        sent = _call(
            tools.handle_send,
            {
                "recipient": "default",
                "kind": "request",
                "payload": {"action": "deploy"},
            },
        )
    finally:
        clear_session_vars(tokens)

    tokens = set_session_vars(profile="default")
    try:
        assert _call(
            tools.handle_claim, {"message_id": sent["message_id"]}
        )["claimed"]
        invalid = _call(
            tools.handle_resolve,
            {
                "message_id": sent["message_id"],
                "status": "done",
                "reply_kind": "approval",
                "reply_payload": {"decision": "deny"},
            },
        )
        approved = _call(
            tools.handle_resolve,
            {
                "message_id": sent["message_id"],
                "status": "done",
                "reply_kind": "approval",
                "reply_payload": {"decision": "approve", "reason": "safe"},
            },
        )
    finally:
        clear_session_vars(tokens)

    assert invalid["error_code"] == "invalid_decision_payload"
    assert isinstance(approved["reply_id"], int)

    tokens = set_session_vars(profile="sophie")
    try:
        reply = _call(tools.handle_inbox, {})["messages"][0]
    finally:
        clear_session_vars(tokens)
    assert reply["kind"] == "approval"
    assert reply["payload"]["decision"] == "approve"


def test_disabled_or_custom_identity_fails_closed(instance_root, monkeypatch):
    _write_policy(instance_root, {"enabled": False, "routes": {}})
    from plugins.agent_bus import tools

    tokens = set_session_vars(profile="sophie")
    try:
        disabled = _call(tools.handle_inbox, {})
    finally:
        clear_session_vars(tokens)
    assert disabled["error_code"] == "agent_bus_disabled"

    _write_policy(instance_root, {"enabled": True, "routes": {}})
    monkeypatch.setenv("HERMES_HOME", str(instance_root / "somewhere-else"))
    custom = _call(tools.handle_inbox, {})
    assert custom["error_code"] == "invalid_profile_identity"


def test_plugin_discovery_exposes_bus_only_when_toolset_enabled(instance_root):
    _write_policy(
        instance_root,
        {"enabled": True, "routes": {"sophie": ["sam"]}},
    )
    import hermes_cli.plugins as plugins_mod
    import model_tools

    plugins_mod.discover_plugins(force=True)
    bus_names = {
        "agent_message_send",
        "agent_message_inbox",
        "agent_message_claim",
        "agent_message_renew",
        "agent_message_resolve",
    }

    def reachable(tools, name):
        direct = {tool["function"]["name"] for tool in tools}
        if name in direct:
            return True
        search = next(
            (tool for tool in tools if tool["function"]["name"] == "tool_search"),
            None,
        )
        return bool(search and name in search["function"]["description"])

    enabled = model_tools.get_tool_definitions(
        enabled_toolsets=["agent_bus"], quiet_mode=True
    )
    disabled = model_tools.get_tool_definitions(
        enabled_toolsets=["terminal"], quiet_mode=True
    )

    assert all(reachable(enabled, name) for name in bus_names)
    assert not any(reachable(disabled, name) for name in bus_names)

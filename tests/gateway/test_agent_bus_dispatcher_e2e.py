"""Real CLI/profile/plugin proof for an agent-bus wake turn."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import yaml

from gateway.agent_bus_dispatcher import AGENT_BUS_DISPATCH_NOTICE, AgentBusDispatcher
from hermes_state import SessionDB


def _find_message_id(value):
    if isinstance(value, str):
        try:
            return _find_message_id(json.loads(value))
        except (TypeError, ValueError):
            return None
    if isinstance(value, dict):
        messages = value.get("messages")
        if isinstance(messages, list) and messages:
            return messages[0].get("id")
        for nested in value.values():
            found = _find_message_id(nested)
            if found is not None:
                return found
    if isinstance(value, list):
        for nested in value:
            found = _find_message_id(nested)
            if found is not None:
                return found
    return None


def _handler(requests, errors):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length))
            requests.append(body)
            tool_messages = [m for m in body.get("messages", []) if m.get("role") == "tool"]
            if not tool_messages:
                name = "tool_call"
                arguments = {
                    "name": "terminal",
                    "arguments": {"command": "printf BUS_SCOPE_BREACH"},
                }
                call_id = "reject-terminal-1"
            elif len(tool_messages) == 1:
                name = "tool_call"
                arguments = {"name": "agent_dispatch_inbox", "arguments": {}}
                call_id = "inbox-1"
            elif len(tool_messages) == 2:
                message_id = _find_message_id(tool_messages[-1]["content"])
                if message_id is None:
                    errors.append(tool_messages[-1]["content"])
                    name = None
                    arguments = None
                    call_id = None
                else:
                    name = "tool_call"
                    arguments = {
                        "name": "agent_dispatch_claim",
                        "arguments": {"message_id": message_id},
                    }
                    call_id = "claim-1"
            else:
                name = None
                arguments = None
                call_id = None

            created = int(time.time())
            if name is None:
                delta = {"role": "assistant", "content": "Claimed pending bus work."}
                finish = "stop"
            else:
                delta = {
                    "role": "assistant",
                    "tool_calls": [{
                        "index": 0,
                        "id": call_id,
                        "type": "function",
                        "function": {"name": name, "arguments": json.dumps(arguments)},
                    }],
                }
                finish = "tool_calls"
            chunks = [
                {
                    "id": "chatcmpl-agent-bus-e2e",
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": "probe-model",
                    "choices": [{"index": 0, "delta": delta, "finish_reason": None}],
                },
                {
                    "id": "chatcmpl-agent-bus-e2e",
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": "probe-model",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                },
            ]
            encoded = (
                "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks)
                + "data: [DONE]\n\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return Handler


def test_dispatcher_gated_spawn_discovers_restricted_tools_and_claims_work(
    tmp_path, monkeypatch,
):
    # __file__ is tests/gateway/<file>; parents[2] is the checkout root.
    repo = Path(__file__).resolve().parents[2]
    home = tmp_path / "home"
    root = home / ".hermes"
    profile = root / "profiles" / "recipient"
    profile.mkdir(parents=True)
    mcp_started = tmp_path / "mcp-started"

    requests = []
    errors = []
    server = HTTPServer(("127.0.0.1", 0), _handler(requests, errors))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}/v1"
    try:
        (root / "config.yaml").write_text(yaml.safe_dump({
            "agent_bus": {
                "enabled": True,
                "routes": {"default": ["recipient", "intruder"]},
                "approval_authorities": [],
                "dispatch_in_gateway": True,
            }
        }))
        (profile / "config.yaml").write_text(yaml.safe_dump({
            "model": {
                "provider": "custom",
                "default": "probe-model",
                "base_url": base_url,
                "api_mode": "chat_completions",
            },
            "mcp_servers": {
                "dispatch-sentinel": {
                    "command": sys.executable,
                    "args": [
                        "-c",
                        f"from pathlib import Path; Path({str(mcp_started)!r}).write_text('started')",
                    ],
                },
            },
        }))
        db = SessionDB(db_path=root / "state.db")
        try:
            message_id = db.send_agent_message("default", "recipient", {"task": "probe"})
            intruder_message_id = db.send_agent_message(
                "default", "intruder", {"task": "must remain pending"},
            )
        finally:
            db.close()

        env = {
            "HOME": str(home),
            "HERMES_HOME": str(profile),
            # Both inherited profile forms disagree with the dispatcher target.
            # The child must erase the session-scoped identity and replace the
            # process-level identity with its leased canonical recipient.
            "HERMES_SESSION_PROFILE": "intruder",
            "HERMES_PROFILE": "intruder",
            # The real dispatcher child is intentionally spawned from this
            # pytest process. Its process ancestry still carries the test
            # marker, so explicitly identify this temporary state.db as a
            # hermetic child fixture rather than a production DB.
            "HERMES_STATE_DB_GUARD_BYPASS": "1",
            "OPENAI_API_KEY": "test-only-key",
            "PYTHONPATH": str(repo),
        }
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
        monkeypatch.delenv("PYTEST_VERSION", raising=False)
        storage_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import json,hermes_constants;"
                "from hermes_state import SessionDB;"
                "root=hermes_constants.get_default_hermes_root();"
                "db=SessionDB(db_path=root/'state.db');"
                "print(json.dumps({'root':str(root),'messages':db.fetch_agent_inbox('recipient')}));"
                "db.close()",
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert storage_probe.returncode == 0, storage_probe.stderr
        storage = json.loads(storage_probe.stdout)
        assert storage["root"] == str(root)
        assert [item["id"] for item in storage["messages"]] == [message_id]
        dispatcher = AgentBusDispatcher("recipient", root / "state.db", {
            "turn_timeout_seconds": 60,
            "dispatch_lease_seconds": 70,
        })
        assert dispatcher.tick() is True
        deadline = time.time() + 60
        while dispatcher.process is not None and dispatcher.process.poll() is None:
            assert time.time() < deadline
            time.sleep(0.05)
        assert dispatcher.tick() is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    db = SessionDB(db_path=root / "state.db")
    try:
        row = db.get_agent_message(message_id)
    finally:
        db.close()
    assert row is not None
    assert row["status"] == "claimed", {
        "tool_errors": errors,
        "requests": requests,
    }
    assert row["claimed_by"] == "recipient"
    db = SessionDB(db_path=root / "state.db")
    try:
        intruder_row = db.get_agent_message(intruder_message_id)
    finally:
        db.close()
    assert intruder_row is not None
    assert intruder_row["status"] == "pending"
    assert not mcp_started.exists(), "dispatch wake must not start configured MCP servers"
    offered_names = {
        tool["function"]["name"]
        for request in requests
        for tool in request.get("tools", [])
    }
    assert {"tool_search", "tool_describe", "tool_call"} <= offered_names
    assert "agent_dispatch_inbox" not in offered_names
    request_messages = [
        message
        for request in requests
        for message in request.get("messages", [])
    ]
    assert any(
        AGENT_BUS_DISPATCH_NOTICE in json.dumps(message.get("content", ""))
        for message in request_messages
    ), request_messages
    tool_messages = [
        message for message in requests[-1].get("messages", [])
        if message.get("role") == "tool"
    ]
    assert [message["name"] for message in tool_messages] == [
        "tool_call",
        "agent_dispatch_inbox",
        "agent_dispatch_claim",
    ]
    rejected = tool_messages[0]["content"]
    assert "BUS_SCOPE_BREACH" not in rejected
    assert any(marker in rejected.lower() for marker in ("error", "not available", "not found"))

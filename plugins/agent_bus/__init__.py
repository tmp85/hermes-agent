"""Shared, opt-in message bus for profiles on one Hermes installation."""

from __future__ import annotations

from plugins.agent_bus.tools import (
    CLAIM_SCHEMA,
    INBOX_SCHEMA,
    RENEW_SCHEMA,
    RESOLVE_SCHEMA,
    SEND_SCHEMA,
    handle_claim,
    handle_inbox,
    handle_renew,
    handle_resolve,
    handle_send,
)

_TOOLS = (
    ("agent_message_send", SEND_SCHEMA, handle_send, "📨"),
    ("agent_message_inbox", INBOX_SCHEMA, handle_inbox, "📥"),
    ("agent_message_claim", CLAIM_SCHEMA, handle_claim, "✋"),
    ("agent_message_renew", RENEW_SCHEMA, handle_renew, "⏱️"),
    ("agent_message_resolve", RESOLVE_SCHEMA, handle_resolve, "✅"),
)


def register(ctx) -> None:
    """Register the bus in its own toolset; it is never part of core tools."""
    for name, schema, handler, emoji in _TOOLS:
        ctx.register_tool(
            name=name,
            toolset="agent_bus",
            schema=schema,
            handler=handler,
            emoji=emoji,
        )

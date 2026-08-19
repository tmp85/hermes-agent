"""Shared, opt-in message bus for profiles on one Hermes installation."""

from __future__ import annotations

from plugins.agent_bus.tools import (
    CLAIM_SCHEMA,
    DISPATCH_CLAIM_SCHEMA,
    DISPATCH_COMPLETE_SCHEMA,
    DISPATCH_INBOX_SCHEMA,
    DISPATCH_RENEW_SCHEMA,
    INBOX_SCHEMA,
    RENEW_SCHEMA,
    RESOLVE_SCHEMA,
    SEND_SCHEMA,
    handle_claim,
    handle_dispatch_complete,
    handle_inbox,
    handle_renew,
    handle_resolve,
    handle_send,
)

_TOOLS = (
    ("agent_message_send", "agent_bus", SEND_SCHEMA, handle_send, "📨"),
    ("agent_message_inbox", "agent_bus", INBOX_SCHEMA, handle_inbox, "📥"),
    ("agent_message_claim", "agent_bus", CLAIM_SCHEMA, handle_claim, "✋"),
    ("agent_message_renew", "agent_bus", RENEW_SCHEMA, handle_renew, "⏱️"),
    ("agent_message_resolve", "agent_bus", RESOLVE_SCHEMA, handle_resolve, "✅"),
    ("agent_dispatch_inbox", "agent_bus_dispatch", DISPATCH_INBOX_SCHEMA, handle_inbox, "📥"),
    ("agent_dispatch_claim", "agent_bus_dispatch", DISPATCH_CLAIM_SCHEMA, handle_claim, "✋"),
    ("agent_dispatch_renew", "agent_bus_dispatch", DISPATCH_RENEW_SCHEMA, handle_renew, "⏱️"),
    (
        "agent_dispatch_complete", "agent_bus_dispatch", DISPATCH_COMPLETE_SCHEMA,
        handle_dispatch_complete, "✅",
    ),
)


def register(ctx) -> None:
    """Register the bus in its own toolset; it is never part of core tools."""
    for name, toolset, schema, handler, emoji in _TOOLS:
        ctx.register_tool(
            name=name,
            toolset=toolset,
            schema=schema,
            handler=handler,
            emoji=emoji,
        )

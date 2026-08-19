---
title: Shared Agent Message Bus
sidebar_label: Agent Message Bus
---

# Shared Agent Message Bus

The bundled `agent_bus` plugin lets named Hermes profiles on one installation exchange durable task handoffs, requests, replies, approvals, and denials through the installation root `state.db`.

The bus is disabled by default. It does not inject mailbox content into active turns or grant authority. Recipients claim a message before acting.

## Configure the root policy

Add the policy to the installation root `config.yaml` (normally `~/.hermes/config.yaml`), not to an individual profile's config:

```yaml
agent_bus:
  enabled: true
  # Opt-in gateway wake dispatcher. Set false to leave delivery manual/cron-only.
  dispatch_in_gateway: true
  poll_interval_seconds: 15
  dispatch_lease_seconds: 600
  turn_timeout_seconds: 300
  retry_backoff_seconds: 15
  retry_backoff_max_seconds: 300
  dispatch_max_attempts: 5
  routes:
    # The installation's primary profile is canonically named "default"
    # even when its agent persona is Tycho.
    default: [sophie, sam, coal, ballast, jepp, copernicus]
    sophie: [default]
    sam: [default]
    coal: [default]
    ballast: [default]
    jepp: [default, copernicus]
    copernicus: [default]
  approval_authorities: [default]
```

Routes are directional. An entry under `default` allows the primary profile (Tycho in this household) to send to those recipients; it does not implicitly allow the reverse route. Missing or malformed policy fails closed.

Enable the `agent_bus` toolset only for profiles that should use it. The plugin tools are not part of Hermes core tools and are not exposed when another restricted toolset list is active.

## Tool lifecycle

1. `agent_message_send` creates a `task` or `request`. Sender identity comes from the active profile and cannot be supplied by the model.
2. `agent_message_inbox` returns messages addressed to that profile, oldest first.
3. `agent_message_claim` atomically claims a pending message. A second claimant receives `claimed: false`.
4. `agent_message_renew` extends a live claim for long work. Expired claims return to `pending`.
5. `agent_message_resolve` finishes the claimed message as `done` or `error` and can atomically create a correlated reply.

`approval` and `denial` are reply kinds. They may answer `request` messages only, and only profiles listed in root `approval_authorities` may issue them.

Senders may supply a sender-scoped `dedupe_key` to make retries idempotent. Payloads must be JSON objects and are limited to 32 KiB after UTF-8 encoding.

## Gateway wake dispatch

With `dispatch_in_gateway: true`, each eligible running profile gateway polls the shared mailbox and leases the oldest due pending message for its canonical profile. The gateway starts one fresh bounded one-shot with a fixed notice naming the restricted wake tools: `agent_dispatch_inbox`, `agent_dispatch_claim`, `agent_dispatch_renew`, and `agent_dispatch_complete`. The notice, command line, process environment, standard input, and gateway logs contain no sender, message ID, kind, payload, correlation, or inbox count.

The agent fetches the real message only through its authorized agent-bus tools. A durable dispatch lease prevents duplicate wakes across gateways; a local active-child guard prevents duplicate wakes inside one gateway. Hermes raises an undersized configured dispatch lease so it always exceeds the child timeout, termination grace, and polling interval, and renews the lease while the child is live. The spawned process identity is also persisted: after a gateway crash or database outage, another gateway renews expired ownership while that process group remains alive and reclaims it only after the owner is gone. Work-claim expiry returns the message to `pending` without erasing this independent wake ownership.

A one-shot which does not claim work is retried with capped exponential backoff. After `dispatch_max_attempts`, automatic wakes for that message are suspended without blocking later inbox work; the message remains visible and manually claimable through `agent_message_inbox`. A child whose process tree cannot be confirmed dead is suspended immediately rather than risking a duplicate wake. Wake dispatch currently requires POSIX process-group containment and therefore fails closed on native Windows.

Set `dispatch_in_gateway: false` as the kill switch. The feature also remains off when the current profile is not named in root routes or its active gateway platform does not have the `agent_bus` toolset enabled.

## Security boundary

A message is a durable request, not delegated capability. It cannot widen the recipient's existing tool access, workspace permissions, approval gates, spending authority, infrastructure authority, or physical-world authority. Do not place credentials, secrets, or large document bodies in payloads.

## Rollout and rollback

For a first rollout, enable one coordinator and one test recipient, verify a harmless send/claim/reply round trip, then expand routes individually. Disable `agent_bus.enabled` or remove the toolset from profiles to stop access. Existing rows remain in `state.db`; disabling the feature does not delete queued history.

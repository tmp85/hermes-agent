---
title: Shared Agent Message Bus
sidebar_label: Agent Message Bus
---

# Shared Agent Message Bus

The bundled `agent_bus` plugin lets named Hermes profiles on one installation exchange durable task handoffs, requests, replies, approvals, and denials through the installation root `state.db`.

The bus is disabled by default. It does not wake agents, inject instructions into active turns, or grant authority. Recipients poll their inbox at safe turn or scheduled-job boundaries and claim a message before acting.

## Configure the root policy

Add the policy to the installation root `config.yaml` (normally `~/.hermes/config.yaml`), not to an individual profile's config:

```yaml
agent_bus:
  enabled: true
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

## Polling

Enabling the plugin does not schedule inbox polling. Add profile operating instructions or cron prompts that poll at the start of a turn or job. Do not splice bus messages into an already-running model turn; the recipient should inspect, claim, and act at a safe boundary.

## Security boundary

A message is a durable request, not delegated capability. It cannot widen the recipient's existing tool access, workspace permissions, approval gates, spending authority, infrastructure authority, or physical-world authority. Do not place credentials, secrets, or large document bodies in payloads.

## Rollout and rollback

For a first rollout, enable one coordinator and one test recipient, verify a harmless send/claim/reply round trip, then expand routes individually. Disable `agent_bus.enabled` or remove the toolset from profiles to stop access. Existing rows remain in `state.db`; disabling the feature does not delete queued history.

# Shared Agent Message Bus Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Add an opt-in, profile-authorized SQLite message bus that lets Hermes profiles on one installation exchange correlated tasks, requests, decisions, and replies without an external service.

**Architecture:** Persist one `agent_messages` table in the installation root `state.db`, deliberately independent of each named profile's own `state.db`. Add transactional methods to `SessionDB`; expose them through a bundled, opt-in `agent_bus` plugin toolset whose handlers derive the active profile from session context and enforce an administrator-owned routing policy from the default profile config. V1 polls explicitly and never injects messages into an active conversation.

**Tech Stack:** Python 3.11, SQLite WAL, Hermes `SessionDB`, Hermes plugin/tool registry, pytest through `scripts/run_tests.sh`.

---

## Design decisions

- The installation root is `get_default_hermes_root()`. Named profiles must not use their profile-local `state.db` for bus traffic.
- Tool callers never supply `sender`, `recipient` for inbox operations, or `claimed_by`; those identities are derived server-side.
- The root `config.yaml` owns the routing and approval policy. Named profiles may enable the toolset locally, but cannot broaden the shared routing graph from their own config.
- Tool exposure is opt-in through bundled plugin `agent_bus` and toolset `plugin_agent_bus`; it is not added to `_HERMES_CORE_TOOLS`.
- V1 operations are send, fetch own inbox, claim, renew lease, and resolve. No push, auto-execution, broadcast, attachments, message mutation, or deletion.
- Payloads are JSON objects, normalized and capped at 32 KiB UTF-8.
- Claims use compare-and-swap and a bounded lease. Expired claims are returned to `pending` before inbox fetches.
- A resolution and any correlated reply are committed in one transaction.

## Task 1: Add schema and storage behavior

**Files:**
- Modify: `hermes_state_common.py`
- Create: `hermes_state_agent_messages.py`
- Modify: `hermes_state.py` (mixin wiring only)
- Test: `tests/test_agent_messages.py`

**Steps:**
1. Write failing tests for schema creation, normalized payload persistence, oldest-first inbox ordering, and existing session/message preservation.
2. Run `scripts/run_tests.sh tests/test_agent_messages.py`; confirm the tests fail because the methods/table do not exist.
3. Add `agent_messages` and indexes to `SCHEMA_SQL` with constrained kind/status values and epoch-float timestamps.
4. Add `AgentMessageMixin` methods for send and fetch, using `_execute_write` for writes and bounded reads; compose it into `SessionDB`.
5. Re-run the focused test file.

## Task 2: Add atomic lifecycle and leases

**Files:**
- Modify: `hermes_state_agent_messages.py`
- Test: `tests/test_agent_messages.py`

**Steps:**
1. Add failing tests for first/second claim, recipient mismatch, non-claimant resolution, lease renewal, stale-claim recovery, and two independent `SessionDB` instances racing for one row.
2. Implement compare-and-swap claim and renew operations.
3. Implement expired-claim reclamation.
4. Implement atomic resolve-plus-reply with `reply_to` correlation.
5. Re-run the focused test file and confirm exactly one concurrent claimant succeeds.

## Task 3: Add the bundled opt-in tool surface

**Files:**
- Create: `plugins/agent_bus/plugin.yaml`
- Create: `plugins/agent_bus/__init__.py`
- Create: `plugins/agent_bus/tools.py`
- Test: `tests/plugins/test_agent_bus_plugin.py`

**Steps:**
1. Write failing tests proving sender derivation from `HERMES_SESSION_PROFILE`, fallback profile resolution, shared root DB selection from a named profile, route denial, sender-spoof impossibility, approval-authority enforcement, and JSON-string tool returns.
2. Add a bundled plugin registering `agent_message_send`, `agent_message_inbox`, `agent_message_claim`, `agent_message_renew`, and `agent_message_resolve` under `agent_bus`.
3. Load root policy through a context-safe default-root config read. Fail closed when disabled, malformed, missing, or when the active identity is `custom`.
4. Restrict direct sends to `task` and `request`; approval/denial replies are created only by resolution and only by configured authorities.
5. Re-run plugin tests.

## Task 4: Verify toolset isolation and real profile topology

**Files:**
- Test: `tests/plugins/test_agent_bus_plugin.py`
- Modify documentation only if the test reveals a necessary setup detail.

**Steps:**
1. Add a real plugin-discovery test against isolated default and named profile homes.
2. Assert the tools are absent when `agent_bus` is not enabled and reachable when explicitly enabled.
3. Exercise A-to-B send, B claim/resolve, and A reply fetch across two profile contexts sharing the same root DB.
4. Run `scripts/run_tests.sh tests/plugins/test_agent_bus_plugin.py tests/test_agent_messages.py`.

## Task 5: Document configuration and rollout

**Files:**
- Create: `docs/user-guide/features/agent-message-bus.md` or the repository's matching feature-doc location discovered during implementation.
- Modify: relevant docs navigation only if required by the docs structure.

**Steps:**
1. Document root policy keys, named-profile toolset enablement, message contracts, approval semantics, polling behavior, and security/non-authority boundaries.
2. Include an allowlisted peer-mesh example with Tycho as broad coordinator and Copernicus restricted to explicitly approved routes.
3. State that enabling the toolset does not itself schedule polling; each profile must poll at turn/job boundaries through its operating instructions or cron prompt.
4. State upgrade/rollback behavior: disabling the plugin/toolset stops access without deleting queued rows.

## Task 6: Final verification

**Steps:**
1. Run focused tests after the final edit: `scripts/run_tests.sh tests/test_agent_messages.py tests/plugins/test_agent_bus_plugin.py`.
2. Run nearby state/plugin regression tests: `scripts/run_tests.sh tests/test_hermes_state.py tests/hermes_cli/test_plugins.py` if focused tests are green and runtime permits.
3. Run `git diff --check` and inspect `git diff --stat` plus the complete diff.
4. Do not commit, push, edit live profile configs, restart gateways, or migrate the live `state.db` without separate operator approval.

## Rollout after merge/release

1. Back up the Watchtower Hermes root and record the snapshot receipt.
2. Upgrade the single Hermes installation normally.
3. Add the root `agent_bus` routing policy, initially disabled.
4. Enable the `agent_bus` toolset only for Tycho and one test sibling.
5. Start with a harmless task packet, verify send/claim/reply and database rows, then test an approval denial.
6. Expand the allowlist profile by profile.
7. Add per-profile turn-start/job-start polling instructions only after the transport passes; do not add active-turn injection.

## Non-goals for v1

- No direct sibling process invocation or automatic agent wake-up.
- No automatic execution of pending messages.
- No new external queue/service, per-agent tables, broadcasts, attachments, or arbitrary SQL tools.
- No permission inheritance: a message or approval cannot widen the recipient's existing tools, workspace, account, money, infrastructure, or physical-world authority.
- No live household configuration or gateway changes as part of source implementation.

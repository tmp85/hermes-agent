"""Content-free durable wake dispatcher for the shared agent bus."""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from hermes_state import SessionDB

logger = logging.getLogger("gateway.run")

_PROCESS_TERM_GRACE_SECONDS = 5.0
_PROCESS_KILL_GRACE_SECONDS = 5.0
_LEASE_SAFETY_MARGIN_SECONDS = 5.0
_GATED_EXEC = (
    "import os,sys;"
    "fd=int(sys.argv[1]);"
    "token=os.read(fd,1);"
    "os.close(fd);"
    "sys.exit(75) if token!=b'1' else os.execv(sys.argv[2],sys.argv[2:])"
)

AGENT_BUS_DISPATCH_NOTICE = (
    "Pending agent-bus work exists. Use agent_dispatch_inbox to inspect it, "
    "agent_dispatch_claim before acting, agent_dispatch_renew during long work, "
    "and agent_dispatch_complete when complete."
)


def agent_bus_dispatch_supported() -> bool:
    """Wake containment currently requires POSIX process-group semantics."""
    return os.name != "nt"


def agent_bus_dispatch_enabled(policy: dict, profile: str, platform_toolsets: dict) -> bool:
    """Fail closed unless policy, route identity, and an active toolset permit dispatch."""
    if not isinstance(policy, dict) or policy.get("enabled") is not True:
        return False
    if policy.get("dispatch_in_gateway") is not True:
        return False
    from hermes_cli.profiles import normalize_profile_name, validate_profile_name

    routes = policy.get("routes")
    if not isinstance(routes, dict):
        return False
    try:
        canonical_profile = normalize_profile_name(profile)
        validate_profile_name(canonical_profile)
        recipient_profiles = set()
        for recipients in routes.values():
            if isinstance(recipients, list):
                for value in recipients:
                    canonical_recipient = normalize_profile_name(str(value))
                    validate_profile_name(canonical_recipient)
                    recipient_profiles.add(canonical_recipient)
    except (TypeError, ValueError):
        return False
    if canonical_profile not in recipient_profiles:
        return False
    return any("agent_bus" in set(toolsets or ()) for toolsets in platform_toolsets.values())


class AgentBusDispatcher:
    """One child at a time; the database dispatch lease protects other gateways."""

    def __init__(
        self, profile: str, db_path: Path | str, config: dict,
        *, spawn: Callable[..., Any] = subprocess.Popen,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.profile = profile
        self.db_path = Path(db_path)
        self.config = config if isinstance(config, dict) else {}
        self.spawn = spawn
        self.clock = clock
        self.process: Optional[Any] = None
        self.lease: Optional[dict] = None
        self.owner_started_at: Optional[float] = None
        self.started_at = 0.0
        self.stopped = False
        self._lifecycle_lock = threading.RLock()

    def _setting(self, name: str, default: float) -> float:
        try:
            value = float(self.config.get(name, default))
            return value if value > 0 else default
        except (TypeError, ValueError):
            return default

    def _retry_at(self, attempts: int) -> float:
        base = self._setting("retry_backoff_seconds", 15)
        maximum = self._setting("retry_backoff_max_seconds", 300)
        return self.clock() + min(maximum, base * (2 ** max(0, attempts - 1)))

    def _max_attempts(self) -> int:
        try:
            return max(1, min(100, int(self.config.get("dispatch_max_attempts", 5))))
        except (TypeError, ValueError):
            return 5

    def _dispatch_lease_seconds(self) -> float:
        """Return a lease that necessarily outlives one child lifecycle."""
        configured = self._setting("dispatch_lease_seconds", 600)
        required = (
            self._setting("turn_timeout_seconds", 300)
            + _PROCESS_TERM_GRACE_SECONDS
            + _PROCESS_KILL_GRACE_SECONDS
            + self._setting("poll_interval_seconds", 15)
            + _LEASE_SAFETY_MARGIN_SECONDS
        )
        lease = max(configured, required)
        if lease > 86_400:
            raise ValueError("agent bus dispatch child lifecycle exceeds maximum lease")
        return lease

    def _db(self) -> SessionDB:
        return SessionDB(db_path=self.db_path)

    @staticmethod
    def _dispatch_owner_alive(row: dict) -> Optional[bool]:
        """Return True/False only when owner liveness is known; None is unsafe."""
        if os.name == "nt":
            return False
        pid = row.get("dispatch_owner_pid")
        started_at = row.get("dispatch_owner_started_at")
        if not pid or started_at is None:
            return False
        import psutil

        try:
            leader = psutil.Process(int(pid))
            if leader.create_time() != float(started_at):
                # PID reuse proves the leader identity changed, but descendants
                # may still survive in the persisted process group. Scan it.
                leader = None
            if (
                leader is not None
                and leader.is_running()
                and leader.status() != psutil.STATUS_ZOMBIE
            ):
                return True
        except psutil.NoSuchProcess:
            pass
        except (psutil.AccessDenied, PermissionError, OSError, ValueError):
            return None
        unknown = False
        try:
            # The session leader may exit while descendants in its stable process
            # group remain alive. Do not mistake that state for completed cleanup.
            for process in psutil.process_iter(["pid", "status"]):
                try:
                    pgid = os.getpgid(process.pid)
                except ProcessLookupError:
                    continue
                except (PermissionError, psutil.AccessDenied, OSError):
                    unknown = True
                    continue
                if pgid != int(pid):
                    continue
                try:
                    if process.status() != psutil.STATUS_ZOMBIE:
                        return True
                except psutil.NoSuchProcess:
                    continue
                except (psutil.AccessDenied, PermissionError, OSError):
                    unknown = True
        except (psutil.AccessDenied, PermissionError, OSError):
            return None
        except Exception:
            logger.exception("agent bus owner liveness check failed")
            return None
        return None if unknown else False

    @staticmethod
    def _local_process_group_alive(pgid: int) -> Optional[bool]:
        """Inspect a just-spawned local group before durable identity is bound."""
        import psutil

        unknown = False
        try:
            for process in psutil.process_iter(["pid"]):
                try:
                    process_group = os.getpgid(process.pid)
                except ProcessLookupError:
                    continue
                except (PermissionError, psutil.AccessDenied, OSError):
                    unknown = True
                    continue
                if process_group != int(pgid):
                    continue
                try:
                    if process.status() != psutil.STATUS_ZOMBIE:
                        return True
                except psutil.NoSuchProcess:
                    continue
                except (psutil.AccessDenied, PermissionError, OSError):
                    unknown = True
        except (psutil.AccessDenied, PermissionError, OSError):
            return None
        except Exception:
            logger.exception("agent bus local process-group check failed")
            return None
        return None if unknown else False

    def _reconcile_expired_dispatches(self, db: SessionDB) -> None:
        """Reclaim expired ownership only after its persisted process is gone."""
        now = self.clock()
        for row in db.list_expired_agent_message_dispatches(self.profile, now):
            message_id = int(row["id"])
            claim = str(row["dispatch_claim"])
            alive = self._dispatch_owner_alive(row)
            if alive is not False:
                if alive is None:
                    logger.warning(
                        "agent bus owner liveness unknown; retaining lease profile=%s",
                        self.profile,
                    )
                renewed = db.renew_agent_message_dispatch(
                    message_id, claim, self._dispatch_lease_seconds(), now,
                )
                if not renewed:
                    raise RuntimeError(
                        "failed to retain dispatch with unknown owner liveness"
                    )
            else:
                attempts = int(row.get("dispatch_attempts") or 1)
                if attempts >= self._max_attempts():
                    recovered = db.suspend_agent_message_dispatch(
                        message_id, claim, "attempt_limit:owner_abandoned", now,
                    )
                else:
                    recovered = db.release_agent_message_dispatch(
                        message_id, claim, self._retry_at(attempts), "owner_abandoned",
                    )
                if not recovered:
                    raise RuntimeError("failed to recover abandoned dispatch lease")

    def _renew_lease(self) -> bool:
        if self.lease is None:
            return False
        db = self._db()
        try:
            renewed = db.renew_agent_message_dispatch(
                self.lease["message_id"], self.lease["dispatch_claim"],
                self._dispatch_lease_seconds(), self.clock(),
            )
            if renewed:
                return True
            # Once the child claims or resolves the message, the work claim or
            # terminal status—not the wake lease—prevents duplicate dispatch.
            row = db.get_agent_message_dispatch_metadata(self.lease["message_id"])
            return row is not None and row["status"] != "pending"
        finally:
            db.close()

    def _release(self, code: str) -> None:
        if self.lease is None:
            return
        db = None
        durable_guard_failed = False
        try:
            db = self._db()
            row = db.get_agent_message_dispatch_metadata(self.lease["message_id"])
            attempts = int((row or {}).get("dispatch_attempts") or 1)
            if attempts >= self._max_attempts():
                suspended = db.suspend_agent_message_dispatch(
                    self.lease["message_id"], self.lease["dispatch_claim"],
                    f"attempt_limit:{code}", self.clock(),
                )
                if not suspended:
                    row = db.get_agent_message_dispatch_metadata(
                        self.lease["message_id"]
                    )
                    durable_guard_failed = (
                        row is None or row["status"] not in {"done", "error"}
                    )
                if not durable_guard_failed:
                    logger.error(
                        "agent bus dispatch suspended profile=%s attempts=%d code=%s",
                        self.profile, attempts, code,
                    )
            elif code == "gateway_shutdown":
                released = db.release_agent_message_dispatch(
                    self.lease["message_id"], self.lease["dispatch_claim"],
                    self.clock(), code,
                )
                if not released:
                    row = db.get_agent_message_dispatch_metadata(
                        self.lease["message_id"]
                    )
                    durable_guard_failed = (
                        row is None or row["status"] not in {"done", "error"}
                    )
            else:
                released = db.release_agent_message_dispatch(
                    self.lease["message_id"], self.lease["dispatch_claim"],
                    self._retry_at(attempts), code,
                )
                if not released:
                    row = db.get_agent_message_dispatch_metadata(
                        self.lease["message_id"]
                    )
                    durable_guard_failed = (
                        row is None or row["status"] not in {"done", "error"}
                    )
        except Exception:
            self.stopped = True
            logger.exception(
                "agent bus dispatch transition raised profile=%s code=%s",
                self.profile, code,
            )
            return
        finally:
            if db is not None:
                db.close()
        if durable_guard_failed:
            self.stopped = True
            logger.critical(
                "agent bus dispatch transition failed profile=%s code=%s",
                self.profile, code,
            )
            return
        self.lease = None
        self.process = None
        self.owner_started_at = None

    def _suspend_for_live_process(self, code: str) -> None:
        """Durably prevent another wake when child liveness cannot be cleared."""
        if self.lease is None:
            return
        self.stopped = True
        suspended = False
        db = None
        try:
            db = self._db()
            suspended = db.suspend_agent_message_dispatch(
                self.lease["message_id"], self.lease["dispatch_claim"],
                code, self.clock(),
            )
            if not suspended:
                row = db.get_agent_message_dispatch_metadata(self.lease["message_id"])
                suspended = row is not None and row["status"] in {"done", "error"}
        except Exception:
            logger.exception(
                "agent bus durable cleanup guard failed profile=%s code=%s",
                self.profile, code,
            )
        finally:
            if db is not None:
                db.close()
        logger.critical(
            "agent bus child cleanup unconfirmed profile=%s durable_guard=%s code=%s",
            self.profile, suspended, code,
        )

    def _terminate_process_tree(self) -> bool:
        """Terminate and confirm the stable process group, even after leader exit."""
        if self.process is None:
            return True
        pid = getattr(self.process, "pid", None)
        if pid and os.name != "nt":
            if self.owner_started_at is not None:
                import psutil

                try:
                    current_leader = psutil.Process(int(pid))
                    if current_leader.create_time() != self.owner_started_at:
                        logger.critical(
                            "agent bus cleanup refused reused process identity profile=%s",
                            self.profile,
                        )
                        return False
                except psutil.NoSuchProcess:
                    pass
                except (psutil.AccessDenied, PermissionError, OSError, ValueError):
                    return False
            row = {
                "dispatch_owner_pid": pid,
                "dispatch_owner_started_at": self.owner_started_at,
            }
            inspect_group = (
                (lambda: self._dispatch_owner_alive(row))
                if self.owner_started_at is not None
                else (lambda: self._local_process_group_alive(pid))
            )
            try:
                if inspect_group() is False:
                    self.process.poll()
                    return True
                os.killpg(pid, signal.SIGTERM)
                deadline = time.monotonic() + _PROCESS_TERM_GRACE_SECONDS
                while time.monotonic() < deadline:
                    if inspect_group() is False:
                        self.process.poll()
                        return True
                    time.sleep(0.05)
                os.killpg(pid, signal.SIGKILL)
                deadline = time.monotonic() + _PROCESS_KILL_GRACE_SECONDS
                while time.monotonic() < deadline:
                    if inspect_group() is False:
                        self.process.poll()
                        return True
                    time.sleep(0.05)
                self.process.poll()
                return inspect_group() is False
            except ProcessLookupError:
                self.process.poll()
                return inspect_group() is False
            except Exception:
                logger.exception(
                    "agent bus process-tree cleanup failed profile=%s", self.profile,
                )
                return False
        try:
            self.process.terminate()
        except Exception:
            pass
        try:
            self.process.wait(timeout=_PROCESS_TERM_GRACE_SECONDS)
        except Exception:
            try:
                self.process.kill()
            except Exception:
                pass
            try:
                self.process.wait(timeout=_PROCESS_KILL_GRACE_SECONDS)
            except Exception:
                pass
        return self.process.poll() is not None

    def _finish_child(self) -> bool:
        assert self.process is not None and self.lease is not None
        now = self.clock()
        timeout = self._setting("turn_timeout_seconds", 300)
        code = None
        if self.process.poll() is None:
            if now - self.started_at < timeout:
                try:
                    renewed = self._renew_lease()
                except Exception:
                    logger.exception(
                        "agent bus lease renewal failed with live child profile=%s",
                        self.profile,
                    )
                    if not self._terminate_process_tree():
                        self._suspend_for_live_process(
                            "process_cleanup_failed:lease_renewal_error"
                        )
                    else:
                        self._suspend_for_live_process("lease_renewal_error")
                    return False
                if not renewed:
                    logger.error(
                        "agent bus dispatch lost lease while child was live profile=%s",
                        self.profile,
                    )
                    if self._terminate_process_tree():
                        self.lease = None
                        self.process = None
                return False
            # A timeout must not free the durable lease while a child is still
            # alive: that would permit a second gateway to wake duplicate work.
            if not self._terminate_process_tree():
                self._suspend_for_live_process("process_cleanup_failed:child_timeout")
                return False
            code = "child_timeout"
        else:
            # A successful leader is not sufficient: descendants in its stable
            # process group must also be gone before the lease can transition.
            returncode = self.process.returncode
            if not self._terminate_process_tree():
                self._suspend_for_live_process("process_cleanup_failed:leader_exit")
                return False
            if returncode != 0:
                code = "child_nonzero"
        db = None
        try:
            db = self._db()
            row = db.get_agent_message_dispatch_metadata(self.lease["message_id"])
            if code is None and row is not None and row["status"] in {"done", "error"}:
                delivered = db.mark_agent_message_dispatch_delivered(
                    self.lease["message_id"], self.lease["dispatch_claim"]
                )
                if not delivered:
                    self.stopped = True
                    logger.critical(
                        "agent bus delivered transition failed profile=%s",
                        self.profile,
                    )
                    return False
                self.lease = None
                self.process = None
                self.owner_started_at = None
                return True
            if code is None and row is not None and row["status"] == "claimed":
                code = "child_unresolved"
        except Exception:
            self.stopped = True
            logger.exception("agent bus finish transition failed profile=%s", self.profile)
            return False
        finally:
            if db is not None:
                db.close()
        self._release(code or "child_no_claim")
        return True

    def tick(self) -> bool:
        """Serialize lifecycle transitions against gateway shutdown."""
        with self._lifecycle_lock:
            try:
                return self._tick_locked()
            except Exception:
                self.stopped = True
                logger.exception("agent bus dispatcher tick failed profile=%s", self.profile)
                return False

    def _tick_locked(self) -> bool:
        """Advance one child or lease and launch one content-free one-shot."""
        if self.stopped or not agent_bus_dispatch_supported():
            return False
        if self.process is not None:
            return self._finish_child()
        db = self._db()
        try:
            db.reclaim_expired_agent_message_claims(self.clock())
            # Unowned spawn failures can be reclaimed directly. Bound processes
            # require OS-liveness reconciliation first.
            self._reconcile_expired_dispatches(db)
            lease = db.lease_agent_message_for_dispatch(
                self.profile, self._dispatch_lease_seconds(), self.clock()
            )
        finally:
            db.close()
        if lease is None:
            return False
        self.lease = lease
        gate_read_fd = None
        gate_write_fd = None
        try:
            child_argv = [
                sys.executable, "-m", "hermes_cli.main", "--profile", self.profile,
                "-t", "agent_bus_dispatch", "--oneshot-fail-closed",
                "-z", AGENT_BUS_DISPATCH_NOTICE,
            ]
            # A wake child has one authoritative identity: the canonical
            # recipient leased by this dispatcher. Session-scoped identity
            # variables can outlive their originating turn; passing one into a
            # new profile one-shot would let it claim a different inbox.
            child_env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith("HERMES_SESSION_")
            }
            child_env["HERMES_PROFILE"] = self.profile
            child_env.pop("HERMES_YOLO_MODE", None)
            child_env.pop("HERMES_ACCEPT_HOOKS", None)
            spawn_kwargs = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "env": child_env,
                "shell": False,
                "start_new_session": True,
            }
            if self.spawn is subprocess.Popen:
                gate_read_fd, gate_write_fd = os.pipe()
                spawn_kwargs["pass_fds"] = (gate_read_fd,)
                child_argv = [
                    sys.executable, "-c", _GATED_EXEC, str(gate_read_fd), *child_argv,
                ]
            self.process = self.spawn(child_argv, **spawn_kwargs)
            if gate_read_fd is not None:
                os.close(gate_read_fd)
                gate_read_fd = None
            self.started_at = self.clock()
            pid = getattr(self.process, "pid", None)
            if pid:
                import psutil

                owner_started_at = psutil.Process(int(pid)).create_time()
                self.owner_started_at = owner_started_at
                db = self._db()
                try:
                    bound = db.bind_agent_message_dispatch_process(
                        lease["message_id"], lease["dispatch_claim"],
                        int(pid), owner_started_at,
                    )
                finally:
                    db.close()
                if not bound:
                    raise RuntimeError("failed to bind dispatch process ownership")
            if gate_write_fd is not None:
                os.write(gate_write_fd, b"1")
                os.close(gate_write_fd)
                gate_write_fd = None
            logger.info("agent bus dispatch launched profile=%s", self.profile)
            return True
        except Exception:
            for fd in (gate_read_fd, gate_write_fd):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if self.process is not None:
                if not self._terminate_process_tree():
                    self._suspend_for_live_process("process_cleanup_failed:spawn_error")
                    logger.critical(
                        "agent bus dispatch spawn cleanup failed profile=%s",
                        self.profile,
                    )
                    return True
            self._release("spawn_error")
            logger.warning("agent bus dispatch spawn failed profile=%s code=spawn_error", self.profile)
            return True

    async def watch_once(self) -> bool:
        if self.stopped:
            return False
        return await asyncio.to_thread(self.tick)

    async def watch(self) -> None:
        interval = self._setting("poll_interval_seconds", 15)
        while not self.stopped:
            await self.watch_once()
            await asyncio.sleep(interval)

    def stop(self) -> None:
        """Stop after any in-flight tick has reached a tracked lifecycle state."""
        with self._lifecycle_lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        self.stopped = True
        if self.process is not None:
            if not self._terminate_process_tree():
                self._suspend_for_live_process("process_cleanup_failed:gateway_shutdown")
                return
        if self.lease is not None:
            self._release("gateway_shutdown")

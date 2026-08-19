"""Gateway lifecycle wiring for the opt-in agent-bus dispatcher."""
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from gateway.config import Platform
from gateway.run import GatewayRunner


def _runner(*, multiplex=False):
    runner = object.__new__(GatewayRunner)
    runner.config = SimpleNamespace(multiplex_profiles=multiplex)
    runner.adapters = {Platform.TELEGRAM: object()}
    runner._agent_bus_dispatcher = None
    runner._spawn_supervised = MagicMock()
    return runner


def _policy(*, enabled=True):
    return {
        "enabled": enabled,
        "dispatch_in_gateway": True,
        "routes": {"default": ["recipient"]},
    }


def _patch_wiring(tmp_path, *, profile="recipient", policy=None, toolsets=None):
    fake_dispatcher = MagicMock()
    fake_dispatcher.watch = MagicMock()
    dispatcher_class = MagicMock(return_value=fake_dispatcher)
    stack = [
        patch("hermes_cli.profiles.get_active_profile_name", return_value=profile),
        patch(
            "hermes_cli.config.read_user_config_raw",
            return_value={"agent_bus": policy or _policy()},
        ),
        patch("hermes_cli.config.load_config", return_value={}),
        patch("hermes_cli.tools_config._get_platform_tools", return_value=toolsets or {"agent_bus"}),
        patch("hermes_constants.get_default_hermes_root", return_value=tmp_path),
        patch("gateway.agent_bus_dispatcher.AgentBusDispatcher", dispatcher_class),
    ]
    return stack, dispatcher_class, fake_dispatcher


def test_eligible_gateway_starts_exactly_one_dispatcher(tmp_path):
    runner = _runner()
    patches, dispatcher_class, fake_dispatcher = _patch_wiring(tmp_path)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
        runner._start_agent_bus_dispatcher()
        runner._start_agent_bus_dispatcher()

    dispatcher_class.assert_called_once_with(
        "recipient", tmp_path / "state.db", _policy(),
    )
    runner._spawn_supervised.assert_called_once_with(
        fake_dispatcher.watch, "agent_bus_dispatcher",
    )


@pytest.mark.parametrize(
    ("multiplex", "profile", "policy", "toolsets"),
    [
        (True, "recipient", _policy(), {"agent_bus"}),
        (False, "custom", _policy(), {"agent_bus"}),
        (False, "recipient", _policy(enabled=False), {"agent_bus"}),
        (False, "recipient", _policy(), {"terminal"}),
    ],
)
def test_ineligible_gateway_fails_closed(
    tmp_path, multiplex, profile, policy, toolsets,
):
    runner = _runner(multiplex=multiplex)
    patches, dispatcher_class, _fake_dispatcher = _patch_wiring(
        tmp_path, profile=profile, policy=policy, toolsets=toolsets,
    )
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
        runner._start_agent_bus_dispatcher()

    dispatcher_class.assert_not_called()
    runner._spawn_supervised.assert_not_called()


def test_unsupported_process_tree_platform_fails_closed(tmp_path):
    runner = _runner()
    patches, dispatcher_class, _fake_dispatcher = _patch_wiring(tmp_path)
    with (
        patches[0], patches[1], patches[2], patches[3], patches[4], patches[5],
        patch(
            "gateway.agent_bus_dispatcher.agent_bus_dispatch_supported",
            return_value=False,
        ),
    ):
        runner._start_agent_bus_dispatcher()

    dispatcher_class.assert_not_called()
    getattr(runner._spawn_supervised, "assert_not_called")()


def test_real_profile_root_config_and_toolset_resolution_start_dispatcher(tmp_path):
    root = tmp_path / ".hermes"
    profile_home = root / "profiles" / "recipient"
    profile_home.mkdir(parents=True)
    (root / "config.yaml").write_text(
        textwrap.dedent(
            """
            agent_bus:
              enabled: true
              dispatch_in_gateway: true
              routes:
                default: [recipient]
            """
        ),
        encoding="utf-8",
    )
    (profile_home / "config.yaml").write_text(
        "platform_toolsets:\n  telegram: [agent_bus]\n",
        encoding="utf-8",
    )
    probe = textwrap.dedent(
        """
        import json
        from types import SimpleNamespace
        from gateway.config import Platform
        from gateway.run import GatewayRunner

        runner = object.__new__(GatewayRunner)
        runner.config = SimpleNamespace(multiplex_profiles=False)
        runner.adapters = {Platform.TELEGRAM: object()}
        runner._agent_bus_dispatcher = None
        supervised = []
        runner._spawn_supervised = lambda callback, name: supervised.append(name)
        runner._start_agent_bus_dispatcher()
        dispatcher = runner._agent_bus_dispatcher
        print(json.dumps({
            "created": dispatcher is not None,
            "profile": getattr(dispatcher, "profile", None),
            "db_path": str(getattr(dispatcher, "db_path", "")),
            "supervised": supervised,
        }))
        """
    )
    env = os.environ.copy()
    env["HOME"] = str(tmp_path)
    env["HERMES_HOME"] = str(profile_home)
    env.pop("PYTEST_CURRENT_TEST", None)
    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(Path(__file__).resolve().parents[2]), env=env,
        text=True, capture_output=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stderr
    state = json.loads(result.stdout.strip().splitlines()[-1])
    assert state == {
        "created": True,
        "profile": "recipient",
        "db_path": str(root / "state.db"),
        "supervised": ["agent_bus_dispatcher"],
    }

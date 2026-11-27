"""Fast checks of the trial launcher, not a guest acceptance result."""

import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import unittest
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

import waf_acceptance as acceptance
import waf_trial as trial


def profile() -> dict[str, str]:
    return {
        "site": trial.SITE,
        "backend": trial.BACKEND,
        "launcher_sha256": "3" * 64,
        "renderer_sha256": "0" * 64,
        "assets_sha256": "1" * 64,
        "policy_sha256": "2" * 64,
    }


def manager_state(unit: str, **overrides: str) -> subprocess.CompletedProcess[str]:
    fields = {
        "Id": unit,
        "LoadState": "not-found",
        "ActiveState": "inactive",
        "MainPID": "0",
        "Job": "",
        **overrides,
    }
    return subprocess.CompletedProcess([], 0, "".join(f"{key}={v}\n" for key, v in fields.items()))


class Trial(unittest.TestCase):
    def test_guest_proof_precedes_loading_bundle_or_contacting_systemd(self) -> None:
        with (
            patch.object(trial, "guest_gate", side_effect=trial.TrialError("no guest")),
            patch.object(trial, "pin") as pin,
            patch.object(trial, "manager_env") as manager,
        ):
            with self.assertRaisesRegex(trial.TrialError, "no guest"):
                trial.execute_trial(Path("/fake"), "a" * 64)
        pin.assert_not_called()
        manager.assert_not_called()

    def test_missing_guest_is_not_success(self) -> None:
        with (
            patch.object(trial, "guest_gate", side_effect=FileNotFoundError),
            patch.object(trial.resource, "setrlimit"),
            patch.object(trial.os, "umask"),
        ):
            self.assertNotEqual(trial.main(["--disposable-guest", "/fake", "a" * 64]), 0)

    def test_guest_cannot_have_an_external_interface(self) -> None:
        with (
            patch.object(trial.os, "geteuid", return_value=1000),
            patch.object(trial, "trusted_file"),
            patch.object(Path, "stat", return_value=Mock(st_mode=0o444, st_size=36)),
            patch.object(Path, "read_bytes", return_value=b"test boot"),
            patch.object(trial, "tool", return_value="/usr/bin/systemd-detect-virt"),
            patch.object(
                trial.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 0),
                    subprocess.CompletedProcess([], 1),
                ],
            ),
            patch.object(trial.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]),
        ):
            with self.assertRaisesRegex(trial.TrialError, "non-loopback"):
                trial.guest_gate()

    def test_swap_requires_an_authoritative_empty_table(self) -> None:
        header = b"Filename\tType\tSize\tUsed\tPriority\n"
        for table, message in (
            (header, None),
            (header + b"/dev/zram0 partition 1024 0 100\n", "active swap"),
            (header.rstrip(), "cannot verify"),
            (b"", "cannot verify"),
        ):
            with self.subTest(table=table), patch.object(Path, "open", return_value=BytesIO(table)):
                if message is None:
                    trial.require_no_swap()
                else:
                    with self.assertRaisesRegex(trial.TrialError, message):
                        trial.require_no_swap()
        with (
            patch.object(Path, "open", side_effect=PermissionError),
            self.assertRaisesRegex(trial.TrialError, "cannot verify zero active swap"),
        ):
            trial.require_no_swap()

    def test_swap_guard_precedes_acceptance_credential_generation(self) -> None:
        assets = {name: Path("/pinned") / name for name in acceptance.BINARIES}
        for permitted in ([], ["register disposable machine"]):
            with (
                self.subTest(permitted=permitted),
                TemporaryDirectory() as tmp,
                patch.object(acceptance, "run", return_value=b"\n".join(acceptance.MODULES)) as run,
            ):
                (Path(tmp) / "fixtures").mkdir()
                checks = [None] * len(permitted) + [trial.TrialError("active swap")]
                guard = Mock(side_effect=checks)
                with self.assertRaisesRegex(trial.TrialError, "active swap"):
                    acceptance.accept(
                        Path(tmp), assets, trial_caddy_start=Mock(), trial_credential_guard=guard
                    )
                self.assertEqual(
                    [call.args[0] for call in run.call_args_list],
                    ["Caddy module inventory", *permitted],
                )

    def test_manifest_refuses_unsupported_site_and_backend(self) -> None:
        reviewed = profile()
        self.assertEqual(trial.manifest(json.dumps(reviewed).encode()), reviewed)
        for field in ("site", "backend"):
            with self.subTest(field=field), self.assertRaisesRegex(trial.TrialError, "topology"):
                trial.manifest(json.dumps({**reviewed, field: "0.0.0.0:80"}).encode())

    def test_manifest_rejects_prior_format_without_launcher_pin(self) -> None:
        legacy = profile()
        del legacy["launcher_sha256"]
        with self.assertRaisesRegex(trial.TrialError, "unexpected trial manifest fields"):
            trial.manifest(json.dumps(legacy).encode())

    def test_rejects_substituted_sources_even_with_same_rendered_policy(self) -> None:
        def digest(data: bytes) -> str:
            return hashlib.sha256(data).hexdigest()

        launcher = Path(trial.__file__).read_bytes()
        renderer = Path(acceptance.__file__).read_bytes()
        policy = acceptance.caddyfile(trial.BACKEND_PORT).encode()
        assets = b"{}"
        data = json.dumps(
            {
                **profile(),
                "launcher_sha256": digest(launcher),
                "renderer_sha256": digest(renderer),
                "policy_sha256": digest(policy),
                "assets_sha256": digest(assets),
            }
        ).encode()
        for name in (None, "waf_trial.py", "waf_acceptance.py"):
            with self.subTest(name=name), TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                staged = root / "waf_trial.py"
                (root / "trial.json").write_bytes(data)
                (root / "sha256.json").write_bytes(assets)
                for path, source in ((staged, launcher), (root / "waf_acceptance.py", renderer)):
                    path.write_bytes(
                        source + (b"\n# type-only fixture\n" if path.name == name else b"")
                    )
                expected_error = f"mismatch: {name}" if name else "manifest lacks required"
                with (
                    patch.object(trial, "__file__", str(staged)),
                    patch.object(trial, "guest_gate"),
                    patch.object(trial, "trusted_file"),
                    patch.object(trial, "manager_env") as manager,
                    self.assertRaisesRegex(trial.TrialError, expected_error),
                ):
                    trial.execute_trial(root, digest(data))
                manager.assert_not_called()

    def test_policy_pin_mismatch_prevents_a_trial(self) -> None:
        renderer = Mock()
        renderer.caddyfile.return_value = "changed Caddyfile"
        with (
            patch.object(trial, "guest_gate"),
            patch.object(trial, "trusted_file"),
            patch.object(trial, "pin", return_value=json.dumps(profile()).encode()),
            patch.object(trial, "load_renderer", return_value=renderer),
            self.assertRaisesRegex(trial.TrialError, "pinned trial policy"),
        ):
            trial.execute_trial(Path("/fake"), "a" * 64)
        renderer.pins.assert_not_called()
        renderer.accept.assert_not_called()

    def test_shared_renderer_uses_only_test_addresses_and_no_persistent_state(self) -> None:
        config = acceptance.caddyfile(trial.BACKEND_PORT)
        self.assertIn(trial.SITE + " {", config)
        self.assertIn(f"reverse_proxy {trial.BACKEND}", config)
        for directive in (
            "admin off",
            "auto_https off",
            "persist_config off",
            "default_bind 127.0.0.1",
            "disable_streaming",
            "enable_hard_fails",
        ):
            self.assertIn(f"    {directive}\n", config)
        self.assertNotIn("output file", config)

    def test_verified_renderer_ignores_unavailable_stock_waf_and_has_fixed_baseline(self) -> None:
        renderer = Path(acceptance.__file__).resolve()
        digest = hashlib.sha256(renderer.read_bytes()).hexdigest()
        with (
            patch.object(trial, "trusted_file"),
            patch.dict(sys.modules, {"lhm.modules.waf": None}),
        ):
            config = trial.load_renderer(renderer, digest).caddyfile(trial.BACKEND_PORT)
        self.assertEqual(
            hashlib.sha256(config.encode()).hexdigest(),
            "65daf0f1a6eda7a7608937d882bfefc5b8ae7aa11eea41a41f434dba5196ba33",
        )

    def test_transient_user_unit_never_contains_a_key(self) -> None:
        unit = f"lhm-waf-trial-{uuid4().hex}.service"
        with patch.object(trial, "tool", return_value="/usr/bin/systemd-run"):
            args = trial.unit_args(
                unit,
                "test launch nonce",
                Path("/private/socket"),
                Path("/pinned/caddy"),
                Path("/temp/config"),
                "0" * 64,
            )
        self.assertIn("--user", args)
        self.assertIn("--description=test launch nonce", args)
        self.assertIn("--property=LoadCredential=waf-api-key:/private/socket", args)
        self.assertIn("--property=NoNewPrivileges=yes", args)
        self.assertIn("--property=LimitCORE=0", args)
        self.assertIn("--property=StandardOutput=null", args)
        self.assertIn("--property=StandardError=null", args)
        self.assertFalse(any("SetCredential" in arg or "--setenv" in arg for arg in args))

    def test_credential_socket_only_serves_the_named_unit(self) -> None:
        unit = f"lhm-waf-trial-{uuid4().hex}.service"
        key = b"only-the-correct-unit"
        proc = Mock(spec=subprocess.Popen)
        proc.poll.return_value = None
        with (
            socket.socket(socket.AF_UNIX) as listener,
            socket.socket(socket.AF_UNIX) as denied,
            socket.socket(socket.AF_UNIX) as allowed,
            patch.object(trial, "require_no_swap") as swap_guard,
        ):
            address = b"\0" + uuid4().hex.encode()
            listener.bind(address)
            listener.listen(2)
            prefix = f"\0{uuid4().hex}/unit/{unit}/".encode()
            for client, credential in ((denied, b"wrong"), (allowed, trial.CREDENTIAL.encode())):
                client.settimeout(1)
                client.bind(prefix + credential)
                client.connect(address)
            trial.deliver(listener, proc, unit, key)
            self.assertEqual(denied.recv(128), b"")
            self.assertEqual(allowed.recv(128), key)
            swap_guard.assert_called_once()

    def test_sigint_with_exited_wait_client_still_stops_and_verifies_exact_unit(self) -> None:
        unit = f"lhm-waf-trial-{UUID(int=1).hex}.service"
        owner = f"LHM WAF trial {UUID(int=2).hex}"
        proc = Mock(spec=subprocess.Popen)
        proc.poll.return_value = -signal.SIGINT
        renderer = Mock(EDGE=18880, CONTROL=18881)
        absent = manager_state(unit)
        active = manager_state(
            unit,
            LoadState="loaded",
            ActiveState="active",
            MainPID="1234",
            Transient="yes",
            Description=owner,
            InvocationID="a" * 32,
        )
        env = {"XDG_RUNTIME_DIR": "/fake"}
        with (
            TemporaryDirectory() as tmp,
            patch.object(trial, "guest_gate"),
            patch.object(trial, "tool", side_effect=lambda name: f"/fake/{name}"),
            patch.object(trial, "uuid4", side_effect=[UUID(int=1), UUID(int=2)]),
            patch.object(trial.subprocess, "Popen", return_value=proc) as launch,
            patch.object(
                trial.subprocess,
                "run",
                side_effect=[absent, active, subprocess.CompletedProcess([], 0), absent],
            ) as manager,
            patch.object(trial, "deliver", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
            ExitStack() as stack,
        ):
            trial.start_caddy(
                stack,
                Path("/fake/caddy"),
                Path(tmp) / "config",
                b"test-only-secret",
                renderer=renderer,
                digest="0" * 64,
                env=env,
            )
        calls = [call.args[0] for call in manager.call_args_list]
        self.assertEqual([args[3] for args in calls], ["show", "show", "stop", "show"])
        self.assertTrue(all(args[-1] == unit for args in calls))
        self.assertTrue(all(call.kwargs["env"] == env for call in manager.call_args_list))
        launch.assert_called_once()
        self.assertEqual(
            launch.call_args.kwargs,
            {
                "env": env,
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            },
        )
        proc.terminate.assert_not_called()

    def test_uncertain_ownership_or_unobserved_start_does_not_stop_a_unit(self) -> None:
        unit = f"lhm-waf-trial-{uuid4().hex}.service"
        for snapshot in (
            manager_state(unit),
            manager_state(unit, LoadState="loaded", Transient="yes", Description="replacement"),
        ):
            with (
                self.subTest(snapshot=snapshot.stdout),
                patch.object(trial, "tool", return_value="/fake/systemctl"),
                patch.object(trial.subprocess, "run", return_value=snapshot) as manager,
                self.assertRaisesRegex(trial.TrialError, f"unresolved trial unit cleanup: {unit}"),
            ):
                trial.TrialUnit(unit, "test launch nonce", {}).cleanup()
            manager.assert_called_once()
            self.assertIn("show", manager.call_args.args[0])

    def test_stop_return_code_does_not_replace_manager_readback(self) -> None:
        unit = f"lhm-waf-trial-{uuid4().hex}.service"
        owner = "test launch nonce"
        active = manager_state(
            unit,
            LoadState="loaded",
            ActiveState="active",
            MainPID="1234",
            Transient="yes",
            Description=owner,
            InvocationID="a" * 32,
        )
        with (
            patch.object(trial, "tool", return_value="/fake/systemctl"),
            patch.object(
                trial.subprocess,
                "run",
                side_effect=[active, subprocess.CompletedProcess([], 0), active],
            ) as manager,
            self.assertRaisesRegex(trial.TrialError, f"unresolved trial unit cleanup: {unit}"),
        ):
            trial.TrialUnit(unit, owner, {}).cleanup()
        commands = [call.args[0][3] for call in manager.call_args_list]
        self.assertEqual(commands, ["show", "stop", "show"])

    def test_lapi_outage_uses_manager_exit_status_not_client(self) -> None:
        unit = f"lhm-waf-trial-{uuid4().hex}.service"
        owner = "test launch nonce"
        manager_failure = manager_state(
            unit,
            LoadState="loaded",
            ActiveState="failed",
            Transient="yes",
            Description=owner,
            InvocationID="a" * 32,
            ExecMainCode="1",
            ExecMainStatus="1",
        )
        proc = Mock(spec=subprocess.Popen)
        with (
            patch.object(trial, "tool", return_value="/fake/systemctl"),
            patch.object(trial.subprocess, "run", return_value=manager_failure),
        ):
            trial.TrialUnit(unit, owner, {}, client=proc).await_failure(timeout=5)
        proc.poll.assert_not_called()
        proc.wait.assert_not_called()

    def test_key_only_enters_caddy_environment_after_policy_and_credential_checks(self) -> None:
        unit = f"lhm-waf-trial-{uuid4().hex}.service"
        key = b"generated-test-credential"
        data = b"verified test policy"
        with TemporaryDirectory() as directory:
            work = Path(directory)
            config, secret = work / "config", work / "credential"
            config.write_bytes(data)
            secret.write_bytes(key)
            secret.chmod(0o400)
            fd = os.open(secret, os.O_RDONLY)
            with (
                patch.object(trial, "guest_gate"),
                patch.object(trial, "trusted_file"),
                patch.dict(
                    os.environ,
                    {
                        "CREDENTIALS_DIRECTORY": f"/run/user/{os.geteuid()}/credentials/{unit}",
                        "UNRELATED_SECRET": "must-not-inherit",
                    },
                ),
                patch.object(trial.os, "open", return_value=fd),
                patch.object(trial.os, "dup2"),
                patch.object(trial.os, "execve") as execve,
            ):
                trial.child(unit, Path("/pinned/caddy"), config, hashlib.sha256(data).hexdigest())
            _, args, env = execve.call_args.args
            self.assertEqual(
                args, ["/pinned/caddy", "run", "--config", "-", "--adapter", "caddyfile"]
            )
            self.assertEqual(env["LHM_WAF_KEY"], key.decode())
            self.assertNotIn("UNRELATED_SECRET", env)
            self.assertNotIn("CREDENTIALS_DIRECTORY", env)

"""Fast checks of the runner's gates; this does not count as WAF acceptance."""

import errno
import hashlib
import json
import os
import subprocess
import sys
import unittest
import unittest.mock
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from unittest.mock import Mock, patch

import waf_acceptance as waf


class Gates(unittest.TestCase):
    def test_asset_and_reference_fifo_are_rejected(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            data = json.dumps(dict.fromkeys(waf.REQUIRED | {waf.STRICT_CONFIG}, "0" * 64)).encode()
            (root / "sha256.json").write_bytes(data)
            fifo = root / "caddy"
            os.mkfifo(fifo)
            with self.assertRaises(waf.Failed):
                waf.pins(root)
            with patch.object(waf, "STRICT_ARTIFACTS", fifo), self.assertRaises(waf.Failed):
                waf.pins(root, strict_pin=hashlib.sha256(data).hexdigest())

    def test_manifest_parent_link_is_not_followed(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "bundle").symlink_to(root)
            (root / "sha256.json").write_text("{}")
            self.assertEqual(waf.main(["--check-assets", str(root / "bundle")]), 1)

    def test_manifest_swap_after_open_reads_original_descriptor(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = root / "sha256.json"
            manifest.write_text("{}")
            original = os.open

            def swap(path: str, flags: int, *, dir_fd: int | None = None) -> int:
                fd = original(path, flags, dir_fd=dir_fd)
                if path == manifest.name:
                    manifest.unlink()
                    manifest.write_text("invalid")
                return fd

            with patch.object(os, "open", swap), self.assertRaisesRegex(waf.Skip, "lacks required"):
                waf.pins(root)
            self.assertEqual(manifest.read_text(), "invalid")

    def test_stock_and_trial_require_their_own_handlers(self) -> None:
        trial = {b"crowdsec", b"http.handlers.lhm_appsec_strict"}
        waf.check_modules(trial, strict=True)
        waf.check_modules(waf.MODULES, strict=False)
        with self.assertRaises(waf.Failed):
            waf.check_modules(trial, strict=False)
        with self.assertRaises(waf.Failed):
            waf.check_modules(waf.MODULES, strict=True)

    def test_mixed_inventory_is_never_accepted(self) -> None:
        modules = waf.MODULES | {waf.STRICT_HANDLER.encode()}
        for strict in (False, True):
            with self.subTest(strict=strict), self.assertRaises(waf.Failed):
                waf.check_modules(modules, strict=strict)

    def test_no_opt_in_does_not_probe_guest_or_assets(self) -> None:
        with patch.object(waf, "attested_guest") as guest, patch.object(waf, "pins") as pins:
            self.assertEqual(waf.main([]), 77)
        guest.assert_not_called()
        pins.assert_not_called()

    def test_missing_attestation_prevents_isolation_launch(self) -> None:
        with (
            patch.object(waf, "attested_guest", side_effect=waf.Skip("not attested")),
            patch.object(waf.os, "execve") as launch,
        ):
            self.assertEqual(waf.main(["--disposable-guest", "/fake"]), 77)
        launch.assert_not_called()

    def test_inner_entry_also_requires_attestation(self) -> None:
        with (
            patch.object(Path, "read_text", return_value="0 1000 1\n"),
            patch.object(waf.os, "geteuid", return_value=0),
            patch.object(waf.os, "readlink", return_value="net:[2]"),
            patch.object(waf.socket, "if_nameindex", return_value=[(1, "lo")]),
            patch.object(waf, "attested_guest", side_effect=waf.Skip("not attested")) as guest,
            patch.object(waf, "pins") as pins,
        ):
            self.assertEqual(waf.main(["--isolated", "/fake", "net:[1]"]), 77)
        guest.assert_called_once_with(isolated=True)
        pins.assert_not_called()

    def test_missing_manifest_is_not_success(self) -> None:
        with TemporaryDirectory() as directory:
            with self.assertRaises(waf.Skip):
                waf.pins(Path(directory))

    def test_manifest_pins_every_required_input(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            pins: dict[str, str] = {}
            for name in waf.REQUIRED:
                artifact = root / name
                artifact.parent.mkdir(exist_ok=True)
                artifact.write_bytes(b"offline gate fixture")
                if name in waf.BINARIES:
                    artifact.chmod(0o700)
                pins[name] = hashlib.sha256(artifact.read_bytes()).hexdigest()
            (root / "sha256.json").write_text(json.dumps(pins))
            self.assertEqual(waf.pins(root), {name: root / name for name in waf.REQUIRED})
            args = ["--check-assets", str(root)]
            with (
                patch.object(waf, "attested_guest") as guest,
                patch.object(waf.os, "execve") as launch,
                patch.object(waf.subprocess, "Popen") as process,
                patch.object(waf, "TemporaryDirectory") as workspace,
                patch.object(waf, "accept") as accept,
                patch.object(Path, "write_bytes") as write_bytes,
                patch.object(Path, "write_text") as write_text,
            ):
                self.assertEqual(waf.main(args), 0)
                self.assertEqual(waf.main(["--check-assets", "relative"]), 77)
                strict = ["--check-assets", "--strict-trial", str(root), "0" * 64]
                self.assertEqual(waf.main(strict), 1)
                for effect in (guest, launch, process, workspace, accept, write_bytes, write_text):
                    effect.assert_not_called()
            (root / "fixtures/acquis.yaml").write_bytes(b"changed")
            self.assertEqual(waf.main(args), 1)
            with self.assertRaisesRegex(waf.Failed, "SHA-256 mismatch"):
                waf.pins(root)

    def test_reserved_credentials_path_is_refused(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            pins: dict[str, str] = {}
            # Populate earlier entries so validation actually reaches the reserved path.
            for name in waf.REQUIRED:
                file = root / name
                file.parent.mkdir(exist_ok=True)
                file.touch(mode=0o700)
                pins[name] = hashlib.sha256(b"").hexdigest()
            (root / waf.MACHINE_CREDS).touch()
            for name in (
                waf.MACHINE_CREDS,
                "fixtures/./local_api_credentials.yaml",
                "fixtures/./config.yaml",
            ):
                with self.subTest(name=name):
                    entries = pins | {name: hashlib.sha256(b"").hexdigest()}
                    (root / "sha256.json").write_text(json.dumps(entries))
                    with self.assertRaisesRegex(waf.Failed, "invalid pinned asset name"):
                        waf.pins(root)

    def test_nonregular_manifest_is_rejected_before_read(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = root / "sha256.json"
            target = root / "target"
            target.touch()
            manifest.symlink_to(target)
            for kind in ("link", "fifo"):
                if kind == "fifo":
                    manifest.unlink()
                    os.mkfifo(manifest)
                with self.subTest(kind=kind), patch.object(Path, "read_bytes") as read:
                    with self.assertRaises(waf.Failed):
                        waf.pins(root)
                    read.assert_not_called()


class ResponseOracle(unittest.TestCase):
    def test_reports_forwarding_separately_from_diagnostic_completion(self) -> None:
        stub = Mock(spec=waf.Counter)
        stub.lock, stub.hits = Lock(), 0
        stub.count.side_effect = lambda: stub.hits

        def observed(*_args: object, **_kwargs: object) -> waf.Observation:
            stub.hits += 1
            return waf.Observation(200, b"backend", 1)

        backend = Mock(spec=waf.Counter)
        backend.observe.side_effect = observed
        with patch("builtins.print") as output:
            failures = waf.response_oracle(backend, stub)
        self.assertEqual(
            failures,
            [
                "candidate reached upstream after AppSec HTTP 404",
                "candidate reached upstream after AppSec HTTP 418",
            ],
        )
        self.assertEqual(backend.get.call_count, 2)
        self.assertEqual(output.call_count, 2)
        for call in output.call_args_list:
            self.assertIn("QUALIFICATION FAILED", call.args[0])

    def test_stub_must_be_consulted_to_count_a_drop(self) -> None:
        stub = Mock(spec=waf.Counter)
        stub.lock, stub.hits = Lock(), 0
        stub.count.return_value = 0
        backend = Mock(spec=waf.Counter)
        backend.observe.return_value = waf.Observation(500, b"", 0)
        with self.assertRaisesRegex(waf.Failed, "stub not consulted"):
            waf.response_oracle(backend, stub)


class StrictTrial(unittest.TestCase):
    def test_exec_memfd_retries_only_unknown_flag(self) -> None:
        base = os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC
        name = "lhm-waf-strict-caddy"
        explicit = unittest.mock.call(name, base | 0x0010)
        with patch.object(
            os, "memfd_create", side_effect=[OSError(errno.EINVAL, ""), 42]
        ) as create:
            self.assertEqual(waf.executable_memfd(), 42)
            self.assertEqual(create.call_args_list, [explicit, unittest.mock.call(name, base)])
        for code in (errno.EPERM, errno.EACCES, errno.ENOMEM):
            with (
                self.subTest(code=code),
                patch.object(os, "memfd_create", side_effect=OSError(code, "")) as create,
            ):
                with self.assertRaises(OSError) as caught:
                    waf.executable_memfd()
                self.assertEqual(caught.exception.errno, code)
                self.assertEqual(create.call_args_list, [explicit])

    @unittest.skipIf(os.geteuid() == 0, "requires an unprivileged user")
    def test_unprivileged_sealed_true(self) -> None:
        binary = Path("/usr/bin/true")
        with ExitStack() as stack:
            try:
                fd = waf.sealed_caddy(stack, binary, waf.digest_file(binary))
                subprocess.run(
                    [f"/proc/self/fd/{fd}"], pass_fds=(fd,), env={}, check=True, timeout=5
                )
            except PermissionError:
                self.skipTest("executable memfds prohibited")

    @staticmethod
    def sealable_memfd() -> int:
        return os.memfd_create("test-caddy", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)

    def test_strict_caddy_uses_one_sealed_copy_across_bundle_swap(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            assets = {name: root / name for name in waf.BINARIES | {waf.STRICT_CONFIG}}
            for name in waf.BINARIES:
                assets[name].write_bytes(name.encode())
                assets[name].chmod(0o700)
            assets[waf.STRICT_CONFIG].write_bytes(waf.STRICT_SEAM.read_bytes())
            work = root / "work"
            (work / "fixtures").mkdir(parents=True)
            verified = {name: waf.digest_file(path) for name, path in assets.items()}
            seen: list[int] = []

            def command(args: list[str | Path], *, pass_fds: tuple[int, ...], **kw: object) -> Mock:
                if args[1] in ("list-modules", "adapt"):
                    (fd,) = pass_fds
                    seen.append(fd)
                    self.assertEqual(args[0], Path(f"/proc/self/fd/{fd}"))
                    assets["caddy"].write_bytes(b"changed")
                    self.assertEqual(os.pread(fd, 32, 0), b"caddy")
                    with self.assertRaises(PermissionError):
                        os.pwrite(fd, b"x", 0)
                    return Mock(stdout=b"crowdsec\n" + waf.STRICT_HANDLER.encode())
                if args[1] in ("version", "-version"):
                    return Mock(stdout=b"version: v1.8.1-909b5157")
                return Mock(stdout=b"synthetic_bouncer_key")

            with (
                patch.object(waf, "executable_memfd", self.sealable_memfd),
                patch.object(waf.subprocess, "run", side_effect=command),
                patch.object(
                    waf.subprocess, "Popen", side_effect=[Mock(), Mock(), waf.Failed("stop")]
                ) as launch,
                patch.object(waf, "wait_listener"),
                patch.object(waf, "Counter"),
                self.assertRaisesRegex(waf.Failed, "stop"),
            ):
                waf.accept(work, assets, strict_verified=verified)
            self.assertEqual(seen, [seen[0], seen[0]])
            self.assertEqual(launch.call_args.kwargs["pass_fds"], (seen[0],))
            self.assertEqual(
                launch.call_args.args[0][:2], [Path(f"/proc/self/fd/{seen[0]}"), "run"]
            )

    def test_changed_caddy_is_not_executed(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binary = root / "caddy"
            binary.write_bytes(b"replacement")
            binary.chmod(0o700)
            assets = {name: root / name for name in waf.BINARIES}
            with (
                patch.object(waf, "executable_memfd", self.sealable_memfd),
                patch.object(waf, "run") as run,
                self.assertRaisesRegex(waf.Failed, "pinned Caddy"),
            ):
                waf.accept(root, assets, strict_verified={"caddy": "0" * 64})
            run.assert_not_called()

    def test_requires_reviewed_manifest_and_distinct_config_pin(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            entries = {name: "0" * 64 for name in waf.REQUIRED}
            manifest = json.dumps(entries).encode()
            (root / "sha256.json").write_bytes(manifest)
            with self.assertRaisesRegex(waf.Failed, "strict manifest pin mismatch"):
                waf.pins(root, strict_pin="0" * 64)
            with self.assertRaisesRegex(waf.Skip, "lacks required"):
                waf.pins(root, strict_pin=hashlib.sha256(manifest).hexdigest())

    def test_repinned_stale_binary_and_unreviewed_reference_are_rejected(self) -> None:
        reviewed = waf.STRICT_ARTIFACTS.read_bytes()
        self.assertEqual(hashlib.sha256(reviewed).hexdigest(), waf.STRICT_ARTIFACTS_SHA256)
        entries = json.loads(reviewed)
        self.assertEqual(waf.digest_file(waf.STRICT_SEAM), entries[waf.STRICT_CONFIG])
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = {name: "0" * 64 for name in waf.REQUIRED} | entries
            manifest["caddy"] = "1" * 64
            data = json.dumps(manifest).encode()
            (root / "sha256.json").write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaisesRegex(waf.Failed, "does not match reviewed caddy"):
                waf.pins(root, strict_pin=digest)
            replacement = root / "replacement.json"
            replacement.write_bytes(data)
            with (
                patch.object(waf, "STRICT_ARTIFACTS", replacement),
                self.assertRaisesRegex(waf.Failed, "independently reviewed pin"),
            ):
                waf.pins(root, strict_pin=digest)
            manifest.update(entries)
            data = json.dumps(manifest).encode()
            (root / "sha256.json").write_bytes(data)
            (root / "caddy").write_bytes(b"stale binary")
            with self.assertRaisesRegex(waf.Failed, "SHA-256 mismatch: caddy"):
                waf.pins(root, strict_pin=hashlib.sha256(data).hexdigest())

    def test_strict_release_accepts_both_official_tool_reports(self) -> None:
        for tool, build_date in (
            ("crowdsec", b"2026-09-03_09:11:02"),
            ("cscli", b"2026-09-03_09:11:44"),
        ):
            with self.subTest(tool=tool):
                report = b"version: v1.8.1-909b5157\nCodename: alphaga\nBuildDate: " + build_date
                self.assertTrue(waf.strict_release(report + b"\nGoVersion: 1.26.1\n"))

    def test_strict_release_rejects_other_versions_and_ambiguous_reports(self) -> None:
        for output in (
            b"version: v1.8.1\n",
            b"version: v1.8.1-rc1\n",
            b"version: v1.8.1-909b5158\n",
            b"version: v1.8.1-909b5157-dirty\n",
            b"version: v1.8.10-909b5157\n",
            b"version: v1.8.0-909b5157\n",
            b"User-Agent: crowdsec/v1.8.1-909b5157-linux\n",
            b"version: v1.8.1-909b5157\nversion: v1.8.1-909b5158\n",
        ):
            with self.subTest(output=output):
                self.assertFalse(waf.strict_release(output))

    def test_anomaly_requires_a_consulted_stub_503_and_zero_hits(self) -> None:
        for count, status, hits in ((1, 503, 0), (0, 503, 0), (1, 200, 0), (1, 503, 1)):
            with self.subTest(count=count, status=status, hits=hits), patch("builtins.print"):
                stub = Mock(spec=waf.Counter)
                stub.lock, stub.hits = Lock(), 0
                stub.count.return_value = count
                backend = Mock(spec=waf.Counter)
                backend.observe.return_value = waf.Observation(status, b"", hits)
                if (count, status, hits) == (1, 503, 0):
                    waf.strict_anomaly(backend, stub, 404)
                    self.assertEqual(stub.status, 404)
                else:
                    with self.assertRaisesRegex(waf.Failed, "503 with zero upstream hits"):
                        waf.strict_anomaly(backend, stub, 404)


class Renderer(unittest.TestCase):
    def test_lab_reuses_shared_policy_without_enabling_live_query(self) -> None:
        source = Path(waf.__file__).resolve().parents[1] / "src"
        with patch.object(sys, "path", [str(source), *sys.path]):
            from lhm.core import caddy_files
            from lhm.modules import waf as shared

            with (
                TemporaryDirectory() as directory,
                patch.object(caddy_files, "ACCESS_LOG", caddy_files.ACCESS_LOG),
                patch.object(caddy_files, "ADMIN_SOCKET", caddy_files.ADMIN_SOCKET),
                patch.object(shared, "render_candidate", wraps=shared.render_candidate) as render,
                patch.object(shared, "check_candidate") as check,
            ):
                work = Path(directory)
                binary = work / "art"
                binary.write_bytes(b"renderer fixture")
                config = waf.candidate_config(work, binary, 18882)
                policy = render.call_args.kwargs["policy"]
                self.assertEqual(
                    waf.MODULES, frozenset(m.encode() for m in shared.STOCK_MODULE_IDS)
                )
                self.assertEqual(waf.STRICT_HANDLER, shared.STRICT_HANDLER)
                self.assertEqual(policy.expected_modules, tuple(sorted(shared.STOCK_MODULE_IDS)))
                self.assertEqual(
                    (policy.site, policy.route, policy.method), (waf.SITE, waf.GUARDED, "GET")
                )
                self.assertEqual(config.policy_digest, policy.fingerprint)
                self.assertEqual(
                    config.artifact_digest, hashlib.sha256(b"renderer fixture").hexdigest()
                )
                self.assertNotIn("disable_streaming", config.text)
                self.assertIn(f"{work}/candidate-access.log", config.text)
                self.assertIn(
                    f"admin unix/{work}/admin.sock|0600\n\tpersist_config off", config.text
                )
                self.assertIn("default_bind 127.0.0.1", config.text)
                self.assertIn("enable_hard_fails", config.text)
                check.assert_called_once()

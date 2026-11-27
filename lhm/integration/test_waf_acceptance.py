"""Fast checks of the runner's gates; this does not count as WAF acceptance."""

import hashlib
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from unittest.mock import Mock, patch

import waf_acceptance as waf


class Gates(unittest.TestCase):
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
            (root / "fixtures/acquis.yaml").write_bytes(b"changed")
            with self.assertRaisesRegex(waf.Failed, "SHA-256 mismatch"):
                waf.pins(root)

    def test_reserved_credentials_path_is_refused(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            pins = {name: "0" * 64 for name in waf.REQUIRED | {waf.MACHINE_CREDS}}
            # Populate earlier entries so validation actually reaches the reserved path.
            for name in waf.REQUIRED:
                file = root / name
                file.parent.mkdir(exist_ok=True)
                file.touch(mode=0o700)
                pins[name] = hashlib.sha256(b"").hexdigest()
            (root / "sha256.json").write_text(json.dumps(pins))
            with self.assertRaisesRegex(waf.Failed, "invalid pinned asset name"):
                waf.pins(root)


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
            from lhm.modules import caddy
            from lhm.modules import waf as shared

            with (
                TemporaryDirectory() as directory,
                patch.object(caddy, "ACCESS_LOG", caddy.ACCESS_LOG),
                patch.object(caddy, "ADMIN_SOCKET", caddy.ADMIN_SOCKET),
                patch.object(shared, "render_candidate", wraps=shared.render_candidate) as render,
                patch.object(shared, "check_candidate") as check,
            ):
                work = Path(directory)
                binary = work / "art"
                binary.write_bytes(b"renderer fixture")
                config = waf.candidate_config(work, binary, 18882)
                policy = render.call_args.kwargs["policy"]
                self.assertEqual(
                    (policy.site, policy.route, policy.method), (waf.SITE, waf.GUARDED, "GET")
                )
                self.assertEqual(config.policy_digest, policy.fingerprint)
                self.assertEqual(
                    config.artifact_digest, hashlib.sha256(b"renderer fixture").hexdigest()
                )
                self.assertNotIn("disable_streaming", config.text)
                self.assertIn("default_bind 127.0.0.1", config.text)
                self.assertIn("enable_hard_fails", config.text)
                check.assert_called_once()

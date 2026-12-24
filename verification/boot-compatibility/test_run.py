"""run.py의 순수 검증 로직 회귀 테스트"""

from __future__ import annotations

import importlib.util
import io
import json
import contextlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


RUN_PATH = Path(__file__).with_name("run.py")
SPEC = importlib.util.spec_from_file_location("boot_compatibility_run", RUN_PATH)
run_module = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(run_module)


class AnalysisStatusTests(unittest.TestCase):
    def test_analysis_log_count_matches_current_sdk_completion_format(self) -> None:
        log = """INFO [Map in Boot] 애플리케이션 구조 분석을 시작합니다.
INFO [Map in Boot] 분석 완료 | READY | Node 3개 | Edge 2개 | Finding 0건 | 0.03초
INFO [Map in Boot] 분석 완료 | PARTIAL | Node 2개 | Edge 1개 | Finding 0건 | 0.02초
"""

        self.assertEqual(2, run_module.Run.analysis_log_count(log))

    def test_read_analysis_status_rejects_only_unrelated_collector_statuses(self) -> None:
        payload = {
            "phase": "COMPLETED",
            "currentInstanceId": "current-1",
            "currentSnapshotId": "snapshot-current-1",
            "collectionStatuses": {"unrelated-collector": "READY"},
            "analysisStatuses": {},
        }
        with patch.object(run_module.Run, "http_request", return_value=(
                200, json.dumps(payload), {"Content-Type": "application/json"})):
            run = run_module.Run("bootcompat-status-check-01")
            with self.assertRaises(run_module.VerificationError):
                run.read_analysis_status(8080, "", username="fixture", password="fixture")

    def test_required_collectors_and_explained_optional_partial(self) -> None:
        payload = {
            "phase": "PARTIAL",
            "currentInstanceId": "current-1",
            "currentSnapshotId": "snapshot-current-1",
            "analysisStatuses": {},
            "collectionStatuses": {
                "starter-endpoint-mapping": "READY",
                "starter-servlet-registration": "READY",
                "starter-servlet-filter": "READY",
                "starter-mvc-architecture": "PARTIAL",
            },
            "diagnostics": [{"adapterId": "starter-mvc-architecture",
                             "summary": "optional child context unavailable"}],
            "persistedSnapshotPresent": False,
            "persistedSnapshotId": None,
            "persistedSnapshotInstanceId": None,
        }
        run_module.validate_analysis_status(
            payload,
            required_collectors={
                "starter-endpoint-mapping",
                "starter-servlet-registration",
                "starter-servlet-filter",
            },
            optional_statuses={"starter-mvc-architecture": {"PARTIAL"}},
            allowed_reasons={"starter-mvc-architecture": {"optional child context unavailable"}},
        )

    def test_dependency_only_web_calls_allow_only_their_exact_partial_evidence(self) -> None:
        reason = next(iter(run_module.WEB_CREDENTIAL_PARTIAL_REASONS))
        payload = {
            "phase": "PARTIAL", "currentInstanceId": "current-1",
            "currentSnapshotId": "snapshot-current-1",
            "collectionStatuses": {"starter-endpoint-mapping": "READY"},
            "analysisStatuses": {"security-credential-usage-analysis": "PARTIAL"},
            "diagnostics": [{"adapterId": "security-credential-usage-analysis", "summary": reason}],
        }
        run_module.validate_analysis_status(
            payload, required_collectors={"starter-endpoint-mapping"},
            optional_statuses=run_module.SECURITY_ANALYSIS_OPTIONAL_STATUSES,
            allowed_reasons=run_module.SECURITY_ANALYSIS_ALLOWED_REASONS,
        )

    def test_missing_required_collector_is_rejected(self) -> None:
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                {"phase": "COMPLETED", "currentInstanceId": "current-1",
                 "currentSnapshotId": "snapshot-current-1", "analysisStatuses": {},
                 "collectionStatuses": {"unexpected": "READY"}},
                required_collectors={"starter-endpoint-mapping"},
            )

    def test_required_failure_stale_identity_and_unknown_partial_reason_are_rejected(self) -> None:
        base = {"phase": "PARTIAL", "currentInstanceId": "current-1",
                "currentSnapshotId": "snapshot-current-1", "analysisStatuses": {},
                "collectionStatuses": {"starter-endpoint-mapping": "READY",
                                       "optional": "PARTIAL"},
                "diagnostics": [{"adapterId": "optional", "summary": "known reason"}],
                "persistedSnapshotPresent": False,
                "persistedSnapshotId": None,
                "persistedSnapshotInstanceId": None}
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                {**base, "collectionStatuses": {**base["collectionStatuses"],
                                                 "starter-endpoint-mapping": "FAILED"}},
                required_collectors={"starter-endpoint-mapping"},
            )
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                {**base, "persistedSnapshotInstanceId": "old-instance"},
                required_collectors={"starter-endpoint-mapping"},
                expected_snapshot_instance_id="current-1",
            )
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                base,
                required_collectors={"starter-endpoint-mapping"},
                optional_statuses={"optional": {"PARTIAL"}},
                allowed_reasons={"optional": {"different reason"}},
            )

    def test_analysis_failure_and_inconsistent_persisted_identity_are_rejected(self) -> None:
        payload = {
            "phase": "COMPLETED", "currentInstanceId": "current-1",
            "currentSnapshotId": "snapshot-current-1",
            "collectionStatuses": {"starter-endpoint-mapping": "READY"},
            "analysisStatuses": {"security-analysis": "FAILED"},
            "persistedSnapshotPresent": True,
            "persistedSnapshotId": "snapshot-old", "persistedSnapshotInstanceId": "old-instance",
        }
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                payload, required_collectors={"starter-endpoint-mapping"},
                required_analysis_statuses={"security-analysis": {"READY"}},
            )
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                {**payload, "analysisStatuses": {}, "persistedSnapshotPresent": False},
                required_collectors={"starter-endpoint-mapping"},
            )


class DependencyComparisonTests(unittest.TestCase):
    def test_equal_graph_ignores_order_and_allows_classified_sdk_addition(self) -> None:
        control = [
            {"group": "org.springframework", "artifact": "spring-context", "version": "7.0.10",
             "scope": "runtime"},
            {"group": "org.springframework.boot", "artifact": "spring-boot", "version": "4.0.9",
             "scope": "runtime"},
        ]
        candidate = [*reversed(control),
                     {"group": "io.github.khuoo4603", "artifact": "map-in-boot-core",
                      "version": "0.1.2-SNAPSHOT", "scope": "runtime"},
                     {"group": "org.ow2.asm", "artifact": "asm", "version": "9.7", "scope": "runtime"}]
        result = run_module.compare_dependency_graphs(
            control, candidate,
            required_modules={"org.springframework:spring-context", "org.springframework.boot:spring-boot"},
            allowed_additions={"io.github.khuoo4603:map-in-boot-core", "org.ow2.asm:asm"},
        )
        self.assertEqual(["io.github.khuoo4603:map-in-boot-core", "org.ow2.asm:asm"],
                         result["allowedAdditions"])

    def test_version_change_missing_required_security_addition_and_malformed_records_fail(self) -> None:
        control = [{"group": "org.springframework", "artifact": "spring-context",
                    "version": "7.0.10", "scope": "runtime"}]
        with self.assertRaises(run_module.VerificationError):
            run_module.compare_dependency_graphs(
                control,
                [{**control[0], "version": "7.0.11"}],
                required_modules={"org.springframework:spring-context"},
            )
        with self.assertRaises(run_module.VerificationError):
            run_module.compare_dependency_graphs(
                control, [], required_modules={"org.springframework:spring-context"})
        with self.assertRaises(run_module.VerificationError):
            run_module.compare_dependency_graphs(
                control,
                [*control, {"group": "org.springframework.security", "artifact": "spring-security-web",
                            "version": "7.0.0", "scope": "runtime"}],
                required_modules={"org.springframework:spring-context"},
            )
        with self.assertRaises(run_module.VerificationError):
            run_module.compare_dependency_graphs(
                control, [{"group": "org.springframework", "artifact": "spring-context"}],
                required_modules=set())

    def test_maven_tree_parses_selected_coordinates_and_mediation_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tree.txt"
            path.write_text("""verification:fixture:war:1.0
- org.springframework:spring-context:jar:7.0.10:compile (version managed from 7.0.9)
\\- org.springframework:spring-context:jar:7.0.9:compile (omitted for conflict with 7.0.10)
""", encoding="utf-8")
            records, decisions = run_module.read_maven_dependency_tree(path)
            self.assertEqual(1, len(records))
            self.assertEqual("7.0.10", records[0]["version"])
            self.assertEqual("dependency-management", records[0]["selectionReason"])
            self.assertTrue(any(item["reason"] == "conflict-mediation" for item in decisions))

    def test_missing_malformed_and_empty_dependency_reports_fail(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(run_module.VerificationError):
                run_module.read_maven_dependency_tree(root / "missing.txt")
            empty = root / "empty.txt"
            empty.write_text("no coordinates here", encoding="utf-8")
            with self.assertRaises(run_module.VerificationError):
                run_module.read_maven_dependency_tree(empty)
            malformed = root / "gradle.json"
            malformed.write_text("{bad", encoding="utf-8")
            with self.assertRaises(run_module.VerificationError):
                run_module.read_gradle_dependency_report(malformed)


class DockerInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.before = {
            "context": "desktop-linux", "dockerServerVersion": "29.10.2",
            "containers": [{"id": "container-1", "name": "host", "state": "running", "status": "Up"}],
            "networks": [{"id": "network-bridge", "name": "bridge"}],
            "volumes": [{"name": "host-volume", "labels": {"owner": "host"}}],
            "images": [{"id": "sha256:base", "name": "base:latest", "digest": "sha256:base"}],
        }

    def test_unchanged_inventory_and_pinned_image_addition_pass(self) -> None:
        after = json.loads(json.dumps(self.before))
        after["images"].append({"id": "sha256:pinned", "name": "tomcat:11", "digest": "sha256:pinned"})
        result = run_module.compare_docker_inventories(
            self.before, after, run_id="bootcompat-test-01", allowed_image_ids={"sha256:pinned"})
        self.assertEqual("PASS", result["status"])
        self.assertEqual(["sha256:pinned"], result["allowedImageAdditions"])

    def test_missing_or_malformed_baseline_is_rejected_bom_safe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "docker-before.json"
            with self.assertRaises(run_module.VerificationError):
                run_module.load_docker_inventory(path)
            path.write_text("\ufeff{broken", encoding="utf-8")
            with self.assertRaises(run_module.VerificationError):
                run_module.load_docker_inventory(path)
            path.write_text("\ufeff" + json.dumps(self.before), encoding="utf-8")
            self.assertEqual("desktop-linux", run_module.load_docker_inventory(path)["context"])

    def test_inventory_baseline_is_saved_under_its_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(
                run_module, "OUTPUT", Path(directory)):
            run = run_module.Run("bootcompat-inventory-check-01")
            with patch.object(run, "docker_inventory", return_value=self.before):
                run.save_docker_inventory("before")
            self.assertTrue((run.output / "docker-before.json").is_file())

    def test_inventory_preserves_external_volume_labels(self) -> None:
        def docker_result(args, **_kwargs):
            command = args[1:]
            if command[:2] == ["ps", "-a"]:
                output = ""
            elif command[:2] == ["network", "ls"]:
                output = "network-1|external-network"
            elif command[:2] == ["network", "inspect"]:
                output = "{}"
            elif command[:2] == ["volume", "ls"]:
                output = "external-volume"
            elif command[:2] == ["volume", "inspect"]:
                output = json.dumps({"com.docker.compose.project": "host"})
            elif command[:2] == ["images", "--no-trunc"]:
                output = ""
            elif command[:2] == ["compose", "ls"]:
                output = "[]"
            elif command[:2] == ["version", "--format"]:
                output = "29.10.2|29.10.2"
            elif command[:2] == ["context", "show"]:
                output = "desktop-linux"
            elif command[:2] == ["info", "--format"]:
                output = "docker-desktop"
            elif command[:2] == ["compose", "version"]:
                output = "5.8.1"
            else:
                self.fail(f"unexpected docker command: {command}")
            return subprocess.CompletedProcess(args, 0, output, "")

        run = run_module.Run("bootcompat-inventory-check-02")
        with patch.object(run_module.subprocess, "run", side_effect=docker_result):
            inventory = run.docker_inventory("test")
        self.assertEqual(
            {"com.docker.compose.project": "host"}, inventory["volumes"][0]["labels"])
        self.assertEqual({}, inventory["networks"][0]["labels"])

    def test_missing_resources_label_change_bridge_drift_and_owned_leftovers_fail(self) -> None:
        mutations = [
            lambda d: d["containers"].clear(),
            lambda d: d["networks"].clear(),
            lambda d: d["volumes"].clear(),
            lambda d: d["containers"][0].update(state="exited"),
            lambda d: d["containers"][0].update(labels={"owner": "changed"}),
            lambda d: d["volumes"][0].update(labels={"owner": "changed"}),
            lambda d: d["networks"][0].update(id="network-bridge-replaced"),
            lambda d: d["networks"][0].update(name="bridge-renamed"),
            lambda d: d["images"].clear(),
            lambda d: d["containers"].append({"id": "owned", "name": "owned",
                                                "labels": {"mapinboot.test.run": "bootcompat-test-01",
                                                           "mapinboot.test.owner": "boot-compatibility-fixture"}}),
        ]
        for mutate in mutations:
            after = json.loads(json.dumps(self.before))
            mutate(after)
            with self.subTest(after=after):
                result = run_module.compare_docker_inventories(
                    self.before, after, run_id="bootcompat-test-01")
                self.assertEqual("FAIL", result["status"])


class RunnerCliTests(unittest.TestCase):
    def test_external_mvc_evidence_allows_only_diagnosed_registration_partial(self) -> None:
        snapshot = {
            "analysisStatus": {
                "starter-endpoint-mapping": "READY",
                "starter-servlet-registration": "PARTIAL",
                "starter-servlet-filter": "READY",
            },
            "evidence": [{"id": "endpoint-evidence"}],
            "nodes": [{"type": "ENDPOINT", "attributes": {
                "path": "/mapinboot/api/status", "httpMethod": "GET",
            }, "evidenceIds": ["endpoint-evidence"]}],
            "runtimeArchitecture": {
                "components": [
                    {"kind": "HANDLER_METHOD", "attributes": {"mapping": "GET /mapinboot/api/status"},
                     "graphNodeIds": ["status-endpoint"], "evidenceIds": ["runtime-evidence"]},
                    {"kind": "DISPATCHER_SERVLET"}, {"kind": "SERVLET_REGISTRATION"},
                ],
                "evidence": [{"id": "runtime-evidence"}],
            },
        }

        with self.assertRaises(run_module.VerificationError):
            run_module.Run.verify_mvc_status_evidence(snapshot)
        self.assertEqual(1, run_module.Run.verify_mvc_status_evidence(
            snapshot, allow_external_registration_partial=True,
            diagnostics=[{"adapterId": "starter-servlet-registration", "summary": "external limit"}]
        )["statusEndpointFacts"])
        with self.assertRaises(run_module.VerificationError):
            run_module.Run.verify_mvc_status_evidence(
                snapshot, allow_external_registration_partial=True, diagnostics=[])

    def test_external_redeploy_accepts_only_known_servlet_registration_partial(self) -> None:
        payload = {
            "phase": "PARTIAL", "currentInstanceId": "instance-1",
            "currentSnapshotId": "snapshot-1",
            "collectionStatuses": {
                "starter-endpoint-mapping": "READY",
                "starter-servlet-registration": "PARTIAL",
                "starter-servlet-filter": "READY",
            },
            "analysisStatuses": {
                "security-filter-registration-analysis": "PARTIAL",
            },
            "diagnostics": [{
                "adapterId": "starter-servlet-registration",
                "summary": "Servlet URL Pattern 미확인",
            }, {
                "adapterId": "security-filter-registration-analysis",
                "summary": "Servlet Filter 또는 Servlet 등록 수집 결과 불완전",
            }],
        }
        run_module.validate_analysis_status(
            payload,
            required_collectors={"starter-endpoint-mapping", "starter-servlet-registration",
                                 "starter-servlet-filter"},
            required_statuses={"starter-servlet-registration": {"READY", "PARTIAL"}},
            optional_statuses=run_module.WEB_RUNTIME_OPTIONAL_STATUSES,
            allowed_reasons=run_module.WEB_RUNTIME_ALLOWED_REASONS,
        )

        payload["diagnostics"][0]["summary"] = "unexplained external partial"
        with self.assertRaises(run_module.VerificationError):
            run_module.validate_analysis_status(
                payload,
                required_collectors={"starter-endpoint-mapping", "starter-servlet-registration",
                                     "starter-servlet-filter"},
                required_statuses={"starter-servlet-registration": {"READY", "PARTIAL"}},
                optional_statuses=run_module.WEB_RUNTIME_OPTIONAL_STATUSES,
                allowed_reasons=run_module.WEB_RUNTIME_ALLOWED_REASONS,
            )

    def test_zero_config_snapshot_directories_do_not_reuse_prior_run_data(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(run_module, "OUTPUT", Path(directory)):
            run = run_module.Run("bootcompat-zero-snapshot-01")
            old_directory = run.output / "snapshots" / "zero-maven-embedded-root"
            old_directory.mkdir(parents=True)
            old_snapshot = old_directory / "snapshot-prior.json"
            old_snapshot.write_text("prior run", encoding="utf-8")

            first = run.new_zero_snapshot_directory("zero-maven-embedded-root")
            second = run.new_zero_snapshot_directory("zero-maven-embedded-root")

            self.assertNotEqual(first, second)
            self.assertTrue(old_snapshot.is_file())
            self.assertEqual([], list(first.iterdir()))
            self.assertEqual([], list(second.iterdir()))

    def test_invalid_arguments_return_argparse_error(self) -> None:
        with patch.object(sys, "argv", ["run.py", "--mode", "invalid"]), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                run_module.main()
        self.assertEqual(2, result.exception.code)

    def test_zero_config_inspection_accepts_null_optional_docker_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(run_module, "OUTPUT", Path(directory)):
            run = run_module.Run("bootcompat-inspect-check-01")
            snapshot_dir = run.output / "snapshots"
            snapshot_dir.mkdir()
            inspect = json.dumps(["PATH=/usr/local/tomcat/bin"]) + "|" + json.dumps(["catalina.sh", "run"])
            inspect += "|null|/usr/local/tomcat|" + json.dumps([{
                "Type": "bind", "Destination": "/usr/local/tomcat/mapinboot-data/snapshots"}])

            def docker_inspect(instance, step, args, *, check=True):
                (instance.logs / f"{step}.log").write_text(inspect, encoding="utf-8")

            with patch.object(run_module.Run, "docker", docker_inspect):
                run.verify_zero_config_container("tomcat", embedded=False, snapshot_dir=snapshot_dir)

    def test_baseline_alias_runs_strict_preflight_and_announces_alias(self) -> None:
        output_root = run_module.ROOT / "build" / "boot-compatibility"
        with tempfile.TemporaryDirectory(dir=output_root) as directory:
            inventory = {"runId": "bootcompat-alias-check-01", "context": "desktop-linux",
                         "containers": [], "networks": [], "volumes": [], "images": []}

            def save(run, label):
                run.baseline.write_text(json.dumps(inventory), encoding="utf-8")
                return inventory

            with patch.object(run_module, "OUTPUT", Path(directory)), \
                    patch.object(run_module.Run, "save_docker_inventory", save), \
                    patch.object(run_module.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "")), \
                    patch.object(sys, "argv", ["run.py", "--mode", "baseline", "--scenario", "preflight",
                                                "--run-id", "bootcompat-alias-check-01"]), \
                    contextlib.redirect_stderr(io.StringIO()) as stderr, contextlib.redirect_stdout(io.StringIO()):
                code = run_module.main()
            self.assertEqual(0, code)
            self.assertIn("MODE_ALIAS", stderr.getvalue())

    def test_infrastructure_and_unmet_product_gates_return_nonzero(self) -> None:
        output_root = run_module.ROOT / "build" / "boot-compatibility"
        with tempfile.TemporaryDirectory(dir=output_root) as directory:
            with patch.object(run_module, "OUTPUT", Path(directory)), \
                    patch.object(run_module.Run, "ensure_run_resources",
                                 side_effect=run_module.VerificationError("기준선 불가")), \
                    patch.object(sys, "argv", ["run.py", "--scenario", "dependencies", "--run-id", "bootcompat-gate-infra"]), \
                    contextlib.redirect_stderr(io.StringIO()):
                infra_code = run_module.main()
            self.assertEqual(1, infra_code)
            with patch.object(run_module, "OUTPUT", Path(directory)), \
                    patch.object(run_module.Run, "ensure_run_resources"), \
                    patch.object(run_module.Run, "ensure_images",
                                 side_effect=run_module.VerificationError("필수 이미지 확인 실패")), \
                    patch.object(sys, "argv", ["run.py", "--scenario", "build", "--run-id", "bootcompat-gate-product"]), \
                    contextlib.redirect_stderr(io.StringIO()):
                product_code = run_module.main()
            self.assertEqual(1, product_code)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Maven·Gradle Boot 소비 앱 검증 진입점"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "verification" / "boot-compatibility"
OUTPUT = ROOT / "build" / "boot-compatibility"
SDK_VERSION = "0.1.2-SNAPSHOT"
IMAGES = {
    "maven": "maven:3.10.3-eclipse-temurin-21-noble@sha256:5f62c5e5b422bad76e19540c6cbc210e03ad56358e82940175899259e323916c",
    "tomcat": "tomcat:11.0.30-jdk21-temurin-noble@sha256:aa98f845f9c44488e35bea4f8d8ec72035d6e91b5c6a30eeeb6ec86360fa740e",
    "browser": "mcr.microsoft.com/playwright:v1.66.0-noble@sha256:53d5d5e3cd8179ce4918b00797931f5bc2c4ea4963349bef423e6d43628308e9",
}
VARIANTS = {
    "control": (False, False, False),
    "host-security": (False, False, True),
    "starter": (True, False, False),
    "starter-host-security": (True, False, True),
    "security": (False, True, False),
    "security-host-security": (False, True, True),
}
WEB_CREDENTIAL_PARTIAL_REASONS = {
    "인증정보 호출 Receiver 또는 호출 경로 확인 불가: " + source + " -> " + target
    + " (호출 Receiver 또는 다음 경로 확인 불가)"
    for source, target in (
        ("com.mapinboot.starter.web.auth.LoginController#status(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;",
         "com.mapinboot.starter.web.auth.SdkLoginService#isAuthenticated (호출 Receiver 또는 다음 경로 확인 불가); "
         "com.mapinboot.starter.web.auth.LoginController#status(Ljakarta/servlet/http/HttpServletRequest;)"
         "Lorg/springframework/http/ResponseEntity; -> com.mapinboot.starter.web.auth.SdkLoginService#csrfToken"),
        ("com.mapinboot.starter.web.api.SnapshotController#snapshot(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;",
         "com.mapinboot.starter.web.access.WebAccessGuard#deniedStatus"),
        ("com.mapinboot.starter.web.api.StatusController#status(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;",
         "com.mapinboot.starter.web.access.WebAccessGuard#deniedStatus"),
        ("com.mapinboot.starter.web.ui.MapInBootUiController#index(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;",
         "com.mapinboot.starter.web.auth.SdkLoginService#hasAuthenticatedSession"),
        ("com.mapinboot.starter.web.auth.LoginController#login(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;",
         "com.mapinboot.starter.web.auth.SdkLoginService#login"),
        ("com.mapinboot.starter.web.auth.LoginController#logout(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;",
         "com.mapinboot.starter.web.auth.SdkLoginService#logout"),
    )
}
SECURITY_ANALYSIS_OPTIONAL_STATUSES = {
    "security-credential-usage-analysis": {"PARTIAL"},
}
SECURITY_ANALYSIS_ALLOWED_REASONS = {
    "security-credential-usage-analysis": WEB_CREDENTIAL_PARTIAL_REASONS | {
        "인증정보 조회와 Method Security 선언만으로 정책 입력 데이터 흐름 확인 불가; 인가 사용 관계 보류",
    },
}
WEB_RUNTIME_OPTIONAL_STATUSES = {
    "security-credential-usage-analysis": {"PARTIAL"},
    "security-filter-registration-analysis": {"PARTIAL"},
    "starter-servlet-registration": {"PARTIAL"},
    "starter-servlet-listener": {"PARTIAL", "UNKNOWN"},
    "starter-servlet-structure": {"PARTIAL"},
}
WEB_RUNTIME_ALLOWED_REASONS = {
    **SECURITY_ANALYSIS_ALLOWED_REASONS,
    "security-filter-registration-analysis": {"Servlet Filter 또는 Servlet 등록 수집 결과 불완전"},
    "starter-servlet-registration": {
        "Servlet URL Pattern 미확인", "Servlet 등록 항목 처리 실패", "Legacy Servlet Mapping Fact 미확인",
    },
    "starter-servlet-listener": {"Servlet Container Listener 목록 미제공"},
    "starter-servlet-structure": {
        "Servlet 구조 입력 일부 미확인: starter-servlet-registration",
        "Servlet 구조 입력 일부 미확인: starter-servlet-listener",
    },
}


class VerificationError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_docker_inventory(path: Path) -> dict:
    if not path.is_file():
        raise VerificationError(f"Docker 기준선 파일이 없음: {path}")
    try:
        inventory = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        raise VerificationError(f"Docker 기준선 JSON을 읽을 수 없음: {path.name}") from error
    if not isinstance(inventory, dict) or not isinstance(inventory.get("context"), str):
        raise VerificationError(f"Docker 기준선에 context가 없음: {path.name}")
    for collection in ("containers", "networks", "volumes", "images"):
        if not isinstance(inventory.get(collection), list):
            raise VerificationError(f"Docker 기준선 배열이 올바르지 않음: {collection}")
        key = "name" if collection == "volumes" else "id"
        if any(not isinstance(item, dict) or not isinstance(item.get(key), str) or not item.get(key)
               for item in inventory[collection]):
            raise VerificationError(f"Docker 기준선 항목이 올바르지 않음: {collection}.{key}")
    return inventory


def compare_docker_inventories(before: dict, after: dict, *, run_id: str,
                               allowed_image_ids: set[str] | None = None) -> dict:
    allowed_image_ids = allowed_image_ids or set()

    def by_key(items: list[dict], key: str) -> dict[str, dict]:
        return {item[key]: item for item in items}

    before_containers = by_key(before["containers"], "id")
    after_containers = by_key(after["containers"], "id")
    before_networks = by_key(before["networks"], "id")
    after_networks = by_key(after["networks"], "id")
    before_volumes = by_key(before["volumes"], "name")
    after_volumes = by_key(after["volumes"], "name")
    before_images = by_key(before["images"], "id")
    after_images = by_key(after["images"], "id")

    before_networks_by_name = by_key(before["networks"], "name")
    after_networks_by_name = by_key(after["networks"], "name")
    before_networks_by_id = by_key(before["networks"], "id")
    after_networks_by_id = by_key(after["networks"], "id")
    changed_networks = sorted(
        f"{name}:{item['id']}->{after_networks_by_name[name]['id']}"
        for name, item in before_networks_by_name.items()
        if name in after_networks_by_name and after_networks_by_name[name]["id"] != item["id"]
    )
    changed_container_names = sorted(
        f"{identifier}:{item['name']}->{after_containers[identifier]['name']}"
        for identifier, item in before_containers.items()
        if identifier in after_containers and after_containers[identifier].get("name") != item.get("name")
    )
    changed_container_states = sorted(
        f"{identifier}:{item.get('state')}->{after_containers[identifier].get('state')}"
        for identifier, item in before_containers.items()
        if identifier in after_containers and after_containers[identifier].get("state") != item.get("state")
    )
    changed_container_labels = sorted(
        identifier for identifier, item in before_containers.items()
        if identifier in after_containers and item.get("labels", {}) != after_containers[identifier].get("labels", {})
    )
    changed_network_labels = sorted(
        name for name, item in before_networks_by_name.items()
        if name in after_networks_by_name and item.get("labels", {}) != after_networks_by_name[name].get("labels", {})
    )
    changed_network_names = sorted(
        f"{identifier}:{item['name']}->{after_networks_by_id[identifier]['name']}"
        for identifier, item in before_networks_by_id.items()
        if identifier in after_networks_by_id and after_networks_by_id[identifier].get("name") != item.get("name")
    )
    changed_volumes = sorted(
        name for name, item in before_volumes.items()
        if name in after_volumes and item.get("labels", {}) != after_volumes[name].get("labels", {})
    )
    leftover_owned = {
        "containers": sorted(item.get("name", item["id"]) for item in after["containers"]
                              if item.get("labels", {}).get("mapinboot.test.run") == run_id),
        "networks": sorted(item.get("name", item["id"]) for item in after["networks"]
                            if item.get("labels", {}).get("mapinboot.test.run") == run_id),
        "volumes": sorted(item.get("name") for item in after["volumes"]
                           if item.get("labels", {}).get("mapinboot.test.run") == run_id),
    }
    added_images = sorted(set(after_images) - set(before_images))
    unapproved_images = sorted(set(added_images) - allowed_image_ids)
    report = {
        "status": "PASS",
        "missingPreExistingContainers": sorted(set(before_containers) - set(after_containers)),
        "addedContainers": sorted(set(after_containers) - set(before_containers)),
        "changedPreExistingContainerNames": changed_container_names,
        "changedPreExistingContainerStates": changed_container_states,
        "changedPreExistingContainerLabels": changed_container_labels,
        "missingPreExistingNetworks": sorted(set(before_networks) - set(after_networks)),
        "addedNetworks": sorted(set(after_networks) - set(before_networks)),
        "changedNetworkIdentityByName": changed_networks,
        "changedPreExistingNetworkNames": changed_network_names,
        "changedPreExistingNetworkLabels": changed_network_labels,
        "missingPreExistingVolumes": sorted(set(before_volumes) - set(after_volumes)),
        "addedVolumes": sorted(set(after_volumes) - set(before_volumes)),
        "changedPreExistingVolumeLabels": changed_volumes,
        "missingPreExistingImages": sorted(set(before_images) - set(after_images)),
        "addedImages": added_images,
        "allowedImageAdditions": sorted(set(added_images) & allowed_image_ids),
        "unapprovedImageAdditions": unapproved_images,
        "leftoverOwnedResources": leftover_owned,
        "contextChanged": before.get("context") != after.get("context"),
        "serverVersionChanged": before.get("dockerServerVersion") != after.get("dockerServerVersion"),
    }
    failures = (
        report["missingPreExistingContainers"] or report["missingPreExistingNetworks"]
        or report["missingPreExistingVolumes"] or report["missingPreExistingImages"]
        or changed_container_names or changed_container_states or changed_container_labels
        or changed_networks or changed_network_names or changed_network_labels or changed_volumes or unapproved_images
        or any(leftover_owned.values()) or report["contextChanged"] or report["serverVersionChanged"]
    )
    if failures:
        report["status"] = "FAIL"
    return report


def compare_dependency_graphs(control: list[dict], candidate: list[dict], *,
                              required_modules: set[str], allowed_additions: set[str] | None = None) -> dict:
    allowed_additions = allowed_additions or set()

    def normalize(records: list[dict]) -> dict[str, set[tuple[str, str]]]:
        if not isinstance(records, list) or not records:
            raise VerificationError("의존성 그래프가 비어 있거나 배열이 아님")
        modules: dict[str, set[tuple[str, str]]] = {}
        for item in records:
            if not isinstance(item, dict):
                raise VerificationError("의존성 그래프 항목이 객체가 아님")
            group, artifact, version, scope = (item.get(key) for key in ("group", "artifact", "version", "scope"))
            if not all(isinstance(value, str) and value.strip() for value in (group, artifact, version, scope)):
                raise VerificationError(f"의존성 좌표가 불완전함: {item}")
            modules.setdefault(f"{group}:{artifact}", set()).add((version, scope))
        return modules

    baseline = normalize(control)
    actual = normalize(candidate)
    missing = sorted(module for module in required_modules if module not in actual)
    changed = {
        module: {"control": sorted(baseline[module]), "candidate": sorted(actual[module])}
        for module in sorted(set(baseline) & set(actual))
        if baseline[module] != actual[module]
    }
    additions = sorted(set(actual) - set(baseline))
    unclassified = sorted(set(additions) - allowed_additions)
    if missing or changed or unclassified:
        details = {"missingRequired": missing, "changed": changed, "unclassifiedAdditions": unclassified}
        raise VerificationError(f"소비 앱 의존성 회귀: {json.dumps(details, sort_keys=True)}")
    return {"status": "PASS", "requiredModules": sorted(required_modules),
            "allowedAdditions": additions, "addedModuleCount": len(additions)}


def read_maven_dependency_tree(path: Path) -> tuple[list[dict], list[dict]]:
    if not path.is_file():
        raise VerificationError(f"Maven dependency tree 보고서 없음: {path.name}")
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as error:
        raise VerificationError(f"Maven dependency tree 보고서 읽기 실패: {path.name}") from error
    coordinate_pattern = re.compile(
        r"([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:(?:[^:\s]+:){2,3}[^:\s]+)"
    )
    selected: dict[tuple[str, str, str, str], dict] = {}
    decisions: list[dict] = []
    for line in lines:
        match = coordinate_pattern.search(line)
        if not match:
            continue
        parts = match.group(1).split(":")
        if len(parts) == 5:
            group, artifact, _kind, version, scope = parts
        elif len(parts) == 6:
            group, artifact, _kind, _classifier, version, scope = parts
        else:
            raise VerificationError(f"Maven dependency 좌표 형식 미지원: {line.strip()}")
        annotation = line[match.end():].strip()
        if "omitted for duplicate" in annotation:
            continue
        omitted = re.search(r"omitted for conflict with ([^ )]+)", annotation)
        requested = None
        reason = "selected"
        if omitted:
            decisions.append({"group": group, "artifact": artifact, "requestedVersion": version,
                              "selectedVersion": omitted.group(1), "scope": scope,
                              "reason": "conflict-mediation"})
            continue
        else:
            managed = re.search(r"(?:version )?managed from ([^ )]+)", annotation)
            if managed:
                requested = managed.group(1)
                reason = "dependency-management"
            if "omitted for" in annotation:
                decisions.append({"group": group, "artifact": artifact, "requestedVersion": version,
                                  "reason": annotation})
                continue
        key = (group, artifact, version, scope)
        selected[key] = {"group": group, "artifact": artifact, "version": version, "scope": scope,
                         "requestedVersion": requested, "selectionReason": reason}
        if requested or reason != "selected":
            decisions.append({"group": group, "artifact": artifact, "requestedVersion": requested,
                              "selectedVersion": version, "scope": scope, "reason": reason})
    if not selected:
        raise VerificationError(f"Maven dependency tree에서 유효 좌표를 찾지 못함: {path.name}")
    return list(selected.values()), decisions


def read_gradle_dependency_report(path: Path) -> list[dict]:
    if not path.is_file():
        raise VerificationError(f"Gradle 의존성 그래프 보고서 없음: {path.name}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        raise VerificationError(f"Gradle 의존성 그래프 JSON 오류: {path.name}") from error
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        raise VerificationError(f"Gradle 의존성 그래프 구조 오류: {path.name}")
    records = payload["dependencies"]
    if not records or any(not isinstance(record, dict) for record in records):
        raise VerificationError(f"Gradle 의존성 그래프가 비었거나 항목 오류: {path.name}")
    for record in records:
        if not all(isinstance(record.get(key), str) and record[key]
                   for key in ("group", "artifact", "version", "scope")):
            raise VerificationError(f"Gradle 의존성 좌표 불완전: {path.name}")
    return records


def validate_analysis_status(payload: dict, *, required_collectors: set[str],
                              required_statuses: dict[str, set[str]] | None = None,
                              required_analysis_statuses: dict[str, set[str]] | None = None,
                              optional_statuses: dict[str, set[str]] | None = None,
                              allowed_reasons: dict[str, set[str]] | None = None,
                              expected_snapshot_instance_id: str | None = None) -> None:
    required_statuses = required_statuses or {}
    required_analysis_statuses = required_analysis_statuses or {}
    optional_statuses = optional_statuses or {}
    allowed_reasons = allowed_reasons or {}
    if not isinstance(payload, dict) or payload.get("phase") not in ("COMPLETED", "PARTIAL"):
        raise VerificationError("SDK 현재 분석 단계가 완료 또는 부분 완료 상태가 아님")
    if not payload.get("currentInstanceId") or not payload.get("currentSnapshotId"):
        raise VerificationError("SDK 현재 분석 또는 Snapshot 식별자가 없음")
    statuses = payload.get("collectionStatuses")
    analysis_statuses = payload.get("analysisStatuses")
    if not isinstance(statuses, dict) or not statuses or not isinstance(analysis_statuses, dict):
        raise VerificationError("SDK Collector 상태가 없거나 구조가 올바르지 않음")
    missing = sorted(required_collectors - statuses.keys())
    if missing:
        raise VerificationError(f"필수 Collector 상태 누락: {missing}")
    diagnostics = payload.get("diagnostics")
    if not isinstance(diagnostics, list):
        diagnostics = []
    reasons_by_collector: dict[str, set[str]] = {}
    for item in diagnostics:
        if isinstance(item, dict) and isinstance(item.get("adapterId"), str) and isinstance(item.get("summary"), str):
            reasons_by_collector.setdefault(item["adapterId"], set()).add(item["summary"])
    missing_analysis = sorted(set(required_analysis_statuses) - analysis_statuses.keys())
    if missing_analysis:
        raise VerificationError(f"필수 Analysis 상태 누락: {missing_analysis}")
    for category, category_statuses, required in (
            ("Collector", statuses, required_statuses),
            ("Analysis", analysis_statuses, required_analysis_statuses)):
        for adapter, status in category_statuses.items():
            if not isinstance(status, str):
                raise VerificationError(f"{category} 상태 형식 오류: {adapter}={status}")
            expected = required.get(adapter)
            if expected is not None and status not in expected:
                raise VerificationError(f"필수 {category} 상태 불일치: {adapter}={status}")
            if status in ("READY", "COMPLETED"):
                continue
            permitted = optional_statuses.get(adapter, set())
            reasons = reasons_by_collector.get(adapter, set())
            if status not in permitted:
                raise VerificationError(
                    f"{category} 상태 허용 범위 초과: {adapter}={status}, 진단={sorted(reasons)}")
            if not reasons or not reasons.issubset(allowed_reasons.get(adapter, set())):
                raise VerificationError(f"{category} 부분 상태 사유 미승인: {adapter}={sorted(reasons)}")
    if "persistedSnapshotPresent" in payload:
        present = payload["persistedSnapshotPresent"]
        persisted_fields = (payload.get("persistedSnapshotId"), payload.get("persistedSnapshotInstanceId"))
        has_all_persisted_fields = all(bool(value) for value in persisted_fields)
        has_any_persisted_field = any(bool(value) for value in persisted_fields)
        if (not isinstance(present, bool) or (present and not has_all_persisted_fields)
                or (not present and has_any_persisted_field)):
            raise VerificationError("보존 Snapshot 상태와 식별자가 일치하지 않음")
    if expected_snapshot_instance_id is not None and payload.get("persistedSnapshotInstanceId") != expected_snapshot_instance_id:
        raise VerificationError("보존 Snapshot Instance ID가 기대한 값과 다름")


class Run:
    def __init__(self, run_id: str):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{7,50}", run_id):
            raise VerificationError("run-id는 소문자·숫자·하이픈 8~51자로 지정")
        self.run_id = run_id
        self.project = f"bootcompat-{run_id[-16:]}"
        self.network = f"{self.project}-net"
        self.maven_cache = f"{self.project}-m2"
        self.output = OUTPUT / "runs" / run_id
        self.logs = self.output / "logs"
        self.repository = self.output / "repository"
        self.resources = self.output / "docker-owned.json"
        self.baseline = self.output / "docker-before.json"
        self.used_ports: set[int] = set()
        self.output.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)

    def command(self, name: str, args: list[str], *, cwd: Path = ROOT,
                env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        log = self.logs / f"{name}.log"
        actual = args
        if os.name == "nt" and args and args[0].lower().endswith(".bat"):
            actual = ["cmd.exe", "/d", "/s", "/c", subprocess.list2cmdline(args)]
        with log.open("w", encoding="utf-8", errors="replace") as output:
            try:
                result = subprocess.run(actual, cwd=cwd, env=env, text=True,
                                        stdout=output, stderr=subprocess.STDOUT, check=False)
            except OSError as error:
                raise VerificationError(f"{name} 명령 실행 실패: {type(error).__name__}") from error
        print(f"{name}: exit={result.returncode} log={log.relative_to(ROOT)}")
        if check and result.returncode != 0:
            tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-35:]
            raise VerificationError(f"{name} 종료 코드 {result.returncode}\n" + "\n".join(tail))
        return result

    def new_zero_snapshot_directory(self, label: str) -> Path:
        directory = self.output / "snapshots" / f"{label}-{uuid.uuid4().hex[:8]}"
        directory.mkdir(parents=True, exist_ok=False)
        return directory

    def docker(self, name: str, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        return self.command(name, ["docker", *args], check=check)

    def docker_text(self, name: str, args: list[str]) -> str:
        self.docker(name, args)
        return (self.logs / f"{name}.log").read_text(encoding="utf-8").strip()

    def docker_inventory(self, label: str) -> dict:
        def query(args: list[str]) -> str:
            result = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
            if result.returncode != 0:
                raise VerificationError(f"Docker {label} inventory 조회 실패: {args[0]}")
            return result.stdout.strip()

        def labels(kind: str, name: str) -> dict:
            raw = query([kind, "inspect", "--format", "{{json .Config.Labels}}" if kind == "container"
                         else "{{json .Labels}}", name])
            try:
                parsed = json.loads(raw) if raw and raw != "<no value>" else {}
            except json.JSONDecodeError as error:
                raise VerificationError(f"Docker {label} {kind} Label JSON이 올바르지 않음") from error
            if not isinstance(parsed, dict):
                return {}
            if kind == "volume":
                return parsed
            return {key: value for key, value in parsed.items()
                    if key in ("mapinboot.test.run", "mapinboot.test.owner")}

        containers = []
        for line in query(["ps", "-a", "--no-trunc", "--format", "{{.ID}}|{{.Names}}|{{.State}}|{{.Status}}"]).splitlines():
            if line:
                identifier, name, state, status = line.split("|", 3)
                containers.append({"id": identifier, "name": name, "state": state, "status": status,
                                   "labels": labels("container", identifier)})
        networks = []
        for line in query(["network", "ls", "--no-trunc", "--format", "{{.ID}}|{{.Name}}"]).splitlines():
            if line:
                identifier, name = line.split("|", 1)
                networks.append({"id": identifier, "name": name, "labels": labels("network", identifier)})
        volumes = [{"name": name, "labels": labels("volume", name)}
                   for name in query(["volume", "ls", "--format", "{{.Name}}"]).splitlines() if name]
        images = []
        for line in query(["images", "--no-trunc", "--digests", "--format",
                           "{{.ID}}|{{.Repository}}:{{.Tag}}|{{.Digest}}"]).splitlines():
            if line:
                identifier, name, digest = line.split("|", 2)
                images.append({"id": identifier, "name": name, "digest": digest})
        compose_output = query(["compose", "ls", "-a", "--format", "json"])
        try:
            compose_projects = json.loads(compose_output) if compose_output else []
        except json.JSONDecodeError as error:
            raise VerificationError("Docker Compose 프로젝트 목록 JSON이 올바르지 않음") from error
        version = query(["version", "--format", "{{.Client.Version}}|{{.Server.Version}}"])
        client_version, server_version = version.split("|", 1)
        return {
            "capturedAtUtc": datetime.now(timezone.utc).isoformat(),
            "context": query(["context", "show"]),
            "dockerClientVersion": client_version,
            "dockerServerVersion": server_version,
            "dockerInfo": {
                "name": query(["info", "--format", "{{.Name}}"]),
                "operatingSystem": query(["info", "--format", "{{.OperatingSystem}}"]),
                "architecture": query(["info", "--format", "{{.Architecture}}"]),
            },
            "composeVersion": query(["compose", "version", "--short"]),
            "containers": containers,
            "composeProjects": compose_projects,
            "networks": networks,
            "volumes": volumes,
            "images": images,
        }

    def save_docker_inventory(self, label: str) -> dict:
        inventory = self.docker_inventory(label)
        inventory["runId"] = self.run_id
        path = self.output / f"docker-{label}.json"
        path.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
        return inventory

    def ensure_run_resources(self) -> None:
        # 실행 리소스 충돌 확인 후 고유 Label을 부여한 네트워크·Maven 캐시만 생성
        baseline = load_docker_inventory(self.baseline)
        if baseline.get("runId") not in (None, self.run_id):
            raise VerificationError("Docker 기준선 run ID가 실행 ID와 다름")
        if any(item.get("labels", {}).get("mapinboot.test.run") == self.run_id
               for kind in ("containers", "networks", "volumes") for item in baseline[kind]):
            raise VerificationError("Docker 기준선에 실행 이전부터 동일 run ID Label 리소스가 있음")
        labels = ["--label", f"mapinboot.test.run={self.run_id}",
                  "--label", "mapinboot.test.owner=boot-compatibility-fixture"]
        for kind, name in (("network", self.network), ("volume", self.maven_cache)):
            inspected = subprocess.run(["docker", kind, "inspect", name], capture_output=True, text=True)
            if inspected.returncode == 0:
                label = subprocess.run(["docker", kind, "inspect", "--format",
                                        '{{index .Labels "mapinboot.test.run"}}|{{index .Labels "mapinboot.test.owner"}}',
                                        name], capture_output=True, text=True, check=False)
                if label.returncode != 0 or label.stdout.strip() != f"{self.run_id}|boot-compatibility-fixture":
                    raise VerificationError(f"실행 ID 리소스 이름 충돌: {kind} {name}")
                continue
            if kind == "network":
                self.docker("docker-network-create", ["network", "create", *labels, name])
            else:
                self.docker("docker-volume-create", ["volume", "create", *labels, name])
        prior = json.loads(self.resources.read_text(encoding="utf-8")) if self.resources.is_file() else {}
        network_id = self.docker_text("owned-network-id", ["network", "inspect", "--format", "{{.Id}}", self.network])
        volume_name = self.docker_text("owned-maven-volume", ["volume", "inspect", "--format", "{{.Name}}", self.maven_cache])
        record = {
            "runId": self.run_id,
            "network": {"name": self.network, "id": network_id,
                        "labels": {"mapinboot.test.run": self.run_id,
                                   "mapinboot.test.owner": "boot-compatibility-fixture"}},
            "mavenCache": {"name": volume_name,
                           "labels": {"mapinboot.test.run": self.run_id,
                                      "mapinboot.test.owner": "boot-compatibility-fixture"}},
            "containers": prior.get("containers", []),
            "ports": prior.get("ports", []),
        }
        self.resources.write_text(json.dumps(record, indent=2), encoding="utf-8")

    def ensure_images(self, names: tuple[str, ...]) -> None:
        for name in names:
            image = IMAGES[name]
            found = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True)
            if found.returncode != 0:
                self.docker(f"pull-{name}", ["pull", image])
            self.docker(f"verify-{name}", ["image", "inspect", "--format",
                                                   "{{.Id}} {{json .RepoDigests}}", image])

    @staticmethod
    def http_request(url: str, username: str | None = None,
                     password: str | None = None) -> tuple[int, str, dict[str, str]]:
        headers = {"Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
        if username is not None and password is not None:
            token = (username + ":" + password).encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(token).decode("ascii")
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode("utf-8", errors="replace"), dict(response.headers)
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode("utf-8", errors="replace"), dict(error.headers)
        except (urllib.error.URLError, TimeoutError, OSError):
            return 0, "", {}

    def free_loopback_port(self) -> int:
        while True:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            if port not in self.used_ports:
                self.used_ports.add(port)
                return port

    def verify_loopback_port(self, name: str, label: str, port: int) -> None:
        bindings = self.docker_text(f"verify-port-{label}",
                                    ["inspect", "--format", "{{json .HostConfig.PortBindings}}", name])
        try:
            published = json.loads(bindings)
        except json.JSONDecodeError as error:
            raise VerificationError(f"컨테이너 Port Binding JSON 오류: {label}") from error
        endpoints = [item for entries in published.values() for item in entries]
        matching = [item for item in endpoints if item.get("HostIp") == "127.0.0.1"
                    and item.get("HostPort") == str(port)]
        if len(matching) != 1 or len(endpoints) != 1:
            raise VerificationError(f"Container Port가 단일 Loopback Endpoint로 제한되지 않음: {label}")
        record = json.loads(self.resources.read_text(encoding="utf-8"))
        ports = record.setdefault("ports", [])
        if any(item.get("port") == port for item in ports):
            raise VerificationError(f"C05 실행에서 Loopback Port가 중복됨: {port}")
        ports.append({"label": label, "port": port, "hostIp": "127.0.0.1"})
        self.resources.write_text(json.dumps(record, indent=2), encoding="utf-8")

    def container_identity(self, name: str) -> tuple[str, str]:
        self.docker(f"inspect-{name}", ["inspect", "--format",
                    '{{.Id}}|{{.State.Pid}}|{{index .Config.Labels "mapinboot.test.run"}}|{{index .Config.Labels "mapinboot.test.owner"}}',
                    name])
        values = (self.logs / f"inspect-{name}.log").read_text(encoding="utf-8").strip().split("|")
        if len(values) != 4 or values[2:] != [self.run_id, "boot-compatibility-fixture"]:
            raise VerificationError(f"컨테이너 소유권 Label 불일치: {name}")
        record = json.loads(self.resources.read_text(encoding="utf-8")) if self.resources.is_file() else {}
        containers = record.setdefault("containers", [])
        item = {"name": name, "id": values[0], "pid": values[1],
                "mapinboot.test.run": self.run_id,
                "mapinboot.test.owner": "boot-compatibility-fixture"}
        if not any(existing.get("id") == values[0] for existing in containers):
            containers.append(item)
            self.resources.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return values[0], values[1]

    def save_container_logs(self, name: str, label: str) -> Path:
        self.docker(f"logs-{label}", ["logs", "--timestamps", name], check=False)
        return self.logs / f"logs-{label}.log"

    def start_embedded(self, war: Path, *, sdk_enabled: bool, web_enabled: bool,
                       host_security: bool, context_path: str, snapshot_dir: Path,
                       label: str, auth_mode: str = "HOST", password: str | None = None,
                       profile: str | None = None, zero_config: bool = False) -> tuple[str, int, str]:
        if not war.is_file():
            raise VerificationError(f"실행 WAR 없음: {war.relative_to(ROOT)}")
        port = self.free_loopback_port()
        name = f"{self.project}-{label}-{uuid.uuid4().hex[:6]}"
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        docker_root = ROOT.as_posix()
        env = ["--env", "SERVER_PORT=8080", "--env", f"SERVER_CONTEXT_PATH={context_path}"]
        if not zero_config:
            env.extend(["--env", f"MAPINBOOT_ENABLED={str(sdk_enabled).lower()}",
                        "--env", f"MAPINBOOT_WEB_ENABLED={str(web_enabled).lower()}",
                        "--env", f"MAPINBOOT_WEB_AUTH_MODE={auth_mode}",
                        "--env", "MAPINBOOT_WEB_REQUIRED_ROLE=MAP_IN_BOOT_ADMIN",
                        "--env", "MAPINBOOT_SNAPSHOT_DIRECTORY=/run-snapshots",
                        "--env", f"FIXTURE_HOST_SECURITY_AUTH_MODE={auth_mode}",
                        "--env", "FIXTURE_HOST_SECURITY_REQUIRED_ROLE=MAP_IN_BOOT_ADMIN"])
            if password is not None:
                env.extend(["--env", f"MAPINBOOT_WEB_LOGIN_PASSWORD={password}"])
        if profile is not None:
            env.extend(["--env", f"SPRING_PROFILES_ACTIVE={profile}"])
        snapshot_target = "/run-snapshots" if not zero_config else "/run-zero-config/mapinboot-data/snapshots"
        war_path = war.as_posix().replace(docker_root, "/workspace", 1)
        args = ["run", "-d", "--name", name, "--network", self.network,
                "--label", f"mapinboot.test.run={self.run_id}",
                "--label", "mapinboot.test.owner=boot-compatibility-fixture",
                "-p", f"127.0.0.1:{port}:8080",
                "--mount", f"type=bind,source={docker_root},target=/workspace,readonly",
                "--mount", f"type=bind,source={snapshot_dir.as_posix()},target={snapshot_target}",
                *(["--workdir", "/run-zero-config"] if zero_config else []),
                *env, "--entrypoint", "sh", IMAGES["maven"], "-c",
                'cp "$1" /tmp/boot-compatibility.war && exec java -jar /tmp/boot-compatibility.war',
                "boot-compatibility", war_path]
        self.docker(f"start-{label}", args)
        self.verify_loopback_port(name, label, port)
        container_id, pid = self.container_identity(name)
        return name, port, pid

    def start_external(self, app_base: Path, *, label: str, sdk_enabled: bool = False,
                       snapshot_dir: Path | None = None,
                       mount_app_base: bool = True, zero_config: bool = False) -> tuple[str, int, str]:
        port = self.free_loopback_port()
        name = f"{self.project}-{label}-{uuid.uuid4().hex[:6]}"
        app_base.mkdir(parents=True, exist_ok=True)
        runtime = []
        mounts = []
        if sdk_enabled:
            if snapshot_dir is None:
                raise VerificationError("외부 SDK 런타임 Snapshot 경로가 필요")
            snapshot_dir.mkdir(parents=True, exist_ok=True)
            if zero_config:
                mounts = ["--mount", f"type=bind,source={snapshot_dir.as_posix()},"
                          "target=/usr/local/tomcat/mapinboot-data/snapshots"]
            else:
                runtime = ["--env", "MAPINBOOT_ENABLED=true",
                           "--env", "MAPINBOOT_WEB_ENABLED=true",
                           "--env", "MAPINBOOT_WEB_AUTH_MODE=HOST",
                           "--env", "MAPINBOOT_WEB_REQUIRED_ROLE=MAP_IN_BOOT_ADMIN",
                           "--env", "MAPINBOOT_SNAPSHOT_DIRECTORY=/run-snapshots"]
                mounts = ["--mount", f"type=bind,source={snapshot_dir.as_posix()},target=/run-snapshots"]
        if mount_app_base:
            mounts = ["--mount", f"type=bind,source={app_base.as_posix()},target=/tmp/bootcompat-webapps,readonly",
                      *mounts]
        args = ["run", "-d", "--name", name, "--network", self.network,
                "--label", f"mapinboot.test.run={self.run_id}",
                "--label", "mapinboot.test.owner=boot-compatibility-fixture",
                "-p", f"127.0.0.1:{port}:8080",
                *mounts, *runtime]
        if mount_app_base:
            args.extend(["--entrypoint", "sh", IMAGES["tomcat"], "-c",
                         "cp -a /tmp/bootcompat-webapps/. /usr/local/tomcat/webapps/ && exec catalina.sh run"])
        else:
            args.append(IMAGES["tomcat"])
        self.docker(f"start-{label}", args)
        self.verify_loopback_port(name, label, port)
        container_id, pid = self.container_identity(name)
        return name, port, pid

    def external_jvm_identity(self, name: str, label: str) -> str:
        identity = self.docker_text(f"{label}-jvm-identity",
                                    ["exec", name, "sh", "-lc", "ps -p 1 -o pid=,lstart="])
        if not identity.startswith("1 "):
            raise VerificationError(f"Tomcat JVM 시작 식별자를 확인하지 못함: {identity}")
        return identity

    def capture_external_thread_dump(self, name: str, label: str) -> str:
        result = self.docker(f"{label}-thread-dump", ["exec", name, "sh", "-lc", "jcmd 1 Thread.print"],
                             check=False)
        dump = (self.logs / f"{label}-thread-dump.log").read_text(encoding="utf-8", errors="replace")
        if result.returncode != 0 or "Full thread dump" not in dump:
            raise VerificationError(f"외부 Tomcat Thread dump를 확보하지 못함: {label}")
        return dump

    @staticmethod
    def analysis_log_count(log: str) -> int:
        return log.count("[Map in Boot] 분석 완료 |")

    @staticmethod
    def verify_external_servlet_topology(snapshot: dict) -> dict:
        runtime = snapshot.get("runtimeArchitecture", {})
        environment = runtime.get("environment", {})
        components = runtime.get("components", [])
        if environment.get("webApplicationType") != "SERVLET" or environment.get("deploymentMode") != "EXTERNAL":
            raise VerificationError(f"외부 WAR 배포 유형이 실제 Servlet 환경과 다름: {environment}")
        if environment.get("serverClassName") is not None or environment.get("serverKind") != "UNKNOWN":
            raise VerificationError(f"외부 Tomcat에 없는 Boot WebServer topology가 생성됨: {environment}")
        if any(component.get("kind", "").startswith(("WEB_SERVER", "TOMCAT_")) for component in components):
            raise VerificationError("외부 Tomcat Snapshot에 확인하지 않은 Boot WebServer/Tomcat topology가 존재")
        dispatcher = next((component for component in components
                           if component.get("kind") == "DISPATCHER_SERVLET"
                           and component.get("className") == "org.springframework.web.servlet.DispatcherServlet"), None)
        if dispatcher is None:
            raise VerificationError("외부 ServletContext의 실제 DispatcherServlet 등록이 Snapshot에 없음")
        evidence_ids = {item.get("id") for item in runtime.get("evidence", [])}
        if not dispatcher.get("evidenceIds") or not set(dispatcher["evidenceIds"]).issubset(evidence_ids):
            raise VerificationError("외부 DispatcherServlet 등록의 Runtime Evidence 참조가 없음")
        return {"dispatcherServletName": dispatcher.get("beanName"),
                "dispatcherMappings": dispatcher.get("attributes", {}).get("urlPatterns"),
                "componentCount": len(components), "fabricatedTopology": False}

    def external_redeploy_smoke(self) -> None:
        username, password = "host-viewer", "fixture-only-password"
        status_policy = {
            "required_statuses": {"starter-servlet-registration": {"READY", "PARTIAL"}},
            "optional_statuses": WEB_RUNTIME_OPTIONAL_STATUSES,
            "allowed_reasons": WEB_RUNTIME_ALLOWED_REASONS,
        }
        app_base = self.output / "tomcat" / f"redeploy-{uuid.uuid4().hex[:8]}"
        snapshots = self.output / "snapshots" / f"external-redeploy-{uuid.uuid4().hex[:8]}"
        app_base.mkdir(parents=True)
        war_a = app_base / "ROOT.war"
        shutil.copy2(self.output / "maven" / "security-host-security"
                     / "boot-compatibility-consumer.war", war_a)
        name, port, host_pid = self.start_external(
            app_base, label="external-redeploy", sdk_enabled=True, snapshot_dir=snapshots,
            mount_app_base=False)
        container_id, _ = self.container_identity(name)
        try:
            self.docker("copy-war-a", ["cp", str(war_a), f"{name}:/tmp/ROOT-a.war"])
            self.docker("deploy-war-a", ["exec", name, "mv", "/tmp/ROOT-a.war",
                                         "/usr/local/tomcat/webapps/ROOT.war"])
            self.verify_tomcat_runtime(name)
            jvm_before = self.external_jvm_identity(name, "external-redeploy-before")
            self.verify_host_http(port, "", host_security=True, username=username, password=password)
            status_a = self.read_analysis_status(
                port, "", username=username, password=password, **status_policy)
            base = f"http://127.0.0.1:{port}"
            snapshot_status, snapshot_body, _ = self.http_request(
                base + "/mapinboot/api/snapshot", username, password)
            if snapshot_status != 200:
                raise VerificationError(f"외부 WAR A Snapshot 조회 실패: {snapshot_status}")
            snapshot_a = json.loads(snapshot_body)
            if not status_a.get("currentInstanceId"):
                raise VerificationError("외부 WAR A 실행 식별자가 없음")
            external_topology = self.verify_external_servlet_topology(snapshot_a)
            log_a_path = self.save_container_logs(name, "external-redeploy-war-a")
            log_a = log_a_path.read_text(encoding="utf-8", errors="replace")
            count_a = self.analysis_log_count(log_a)
            if count_a != 1:
                raise VerificationError(f"외부 WAR A 분석 종료 로그가 한 번이 아님: {count_a}")
            for _ in range(3):
                repeated_status = self.read_analysis_status(port, "", username=username, password=password,
                                                            deadline_seconds=5, **status_policy)
                repeated_snapshot_status, _, _ = self.http_request(
                    base + "/mapinboot/api/snapshot", username, password)
                if repeated_status.get("currentInstanceId") != status_a.get("currentInstanceId"):
                    raise VerificationError("상태 GET 이후 WAR A 실행 식별자가 바뀜")
                if repeated_snapshot_status != 200:
                    raise VerificationError("반복 Snapshot GET 실패")
            print(f"EXTERNAL_WAR_A_PASS container={container_id[:12]} host_pid={host_pid} "
                  f"jvm={jvm_before!r} current={status_a['currentInstanceId']} "
                  f"snapshot={snapshot_a.get('instanceId')} analyses={count_a}")
            print(f"EXTERNAL_SERVLET_TOPOLOGY_PASS {json.dumps(external_topology, ensure_ascii=False)}")

            exploded = "/usr/local/tomcat/webapps/ROOT"
            if self.docker("check-war-a-expanded", ["exec", name, "test", "-d", exploded],
                           check=False).returncode != 0:
                raise VerificationError("Tomcat 외부 WAR A 확장 디렉터리를 확인하지 못함")
            self.docker("undeploy-war-a-files", ["exec", name, "sh", "-lc",
                         "mkdir -p /tmp/bootcompat-retired && "
                         "mv /usr/local/tomcat/webapps/ROOT.war /tmp/bootcompat-retired/ROOT-a.war && "
                         "mv /usr/local/tomcat/webapps/ROOT /tmp/bootcompat-retired/ROOT-a"])
            deadline = time.monotonic() + 120
            removal_status = 0
            while time.monotonic() < deadline:
                removal_status, _, _ = self.http_request(base + "/host/marker")
                if removal_status == 404:
                    break
                time.sleep(1)
            if removal_status != 404:
                raise VerificationError(f"WAR A 제거 뒤 Host 경로가 종료되지 않음: {removal_status}")
            jvm_after_undeploy = self.external_jvm_identity(name, "external-redeploy-after-undeploy")
            if jvm_after_undeploy != jvm_before:
                raise VerificationError("WAR A undeploy 중 Tomcat JVM identity가 바뀜")
            dump = self.capture_external_thread_dump(name, "external-redeploy-after-undeploy")
            if '"map-in-boot-runtime"' in dump:
                raise VerificationError("WAR A 종료 후 SDK executor thread가 남아 있음")
            undeploy_log_path = self.save_container_logs(name, "external-redeploy-after-undeploy")
            undeploy_log = undeploy_log_path.read_text(encoding="utf-8", errors="replace")
            if "Undeploying context" not in undeploy_log:
                raise VerificationError("Tomcat 로그에 WAR A context undeploy 근거가 없음")
            if self.analysis_log_count(undeploy_log) != 1:
                raise VerificationError("반복 status/snapshot GET 뒤 WAR A 분석 횟수가 한 번이 아님")
            leak_markers = [marker for marker in ("clearReferencesThreads", "ThreadLocal leak", "memory leak")
                            if marker.lower() in undeploy_log.lower()]
            print(f"EXTERNAL_WAR_A_UNDEPLOY_PASS http={removal_status} "
                  f"jvm={jvm_after_undeploy!r} sdk_thread_present=false leak_warnings={leak_markers}")

            war_b = app_base / "ROOT.war"
            shutil.copy2(self.output / "gradle" / "security-host-security" / "libs"
                         / "boot-compatibility-consumer.war", war_b)
            self.docker("copy-war-b", ["cp", str(war_b), f"{name}:/tmp/ROOT-b.war"])
            self.docker("deploy-war-b", ["exec", name, "mv", "/tmp/ROOT-b.war",
                                         "/usr/local/tomcat/webapps/ROOT.war"])
            deadline = time.monotonic() + 120
            host_status = 0
            while time.monotonic() < deadline:
                host_status, _, _ = self.http_request(base + "/host/marker")
                if host_status == 200:
                    break
                time.sleep(1)
            if host_status != 200:
                raise VerificationError(f"같은 JVM WAR B Host 경로 준비 실패: {host_status}")
            jvm_after_redeploy = self.external_jvm_identity(name, "external-redeploy-after-b")
            if jvm_after_redeploy != jvm_before:
                raise VerificationError("WAR B가 Tomcat 재기동 후 배포됨")
            self.verify_host_http(port, "", host_security=True, username=username, password=password)
            status_b = self.read_analysis_status(
                port, "", username=username, password=password, **status_policy)
            if status_b.get("currentInstanceId") == status_a.get("currentInstanceId"):
                raise VerificationError("WAR B가 새 SDK 실행 Instance ID를 만들지 않음")
            for _ in range(3):
                repeated_status = self.read_analysis_status(port, "", username=username, password=password,
                                                            deadline_seconds=5, **status_policy)
                repeated_snapshot_status, _, _ = self.http_request(
                    base + "/mapinboot/api/snapshot", username, password)
                if repeated_status.get("currentInstanceId") != status_b.get("currentInstanceId"):
                    raise VerificationError("상태 GET 이후 WAR B 실행 식별자가 바뀜")
                if repeated_snapshot_status != 200:
                    raise VerificationError("반복 Snapshot GET 실패")
            log_b_path = self.save_container_logs(name, "external-redeploy-war-b")
            log_b = log_b_path.read_text(encoding="utf-8", errors="replace")
            count_b = self.analysis_log_count(log_b)
            if count_b != 2:
                raise VerificationError(f"같은 JVM WAR A/B 총 분석 종료 로그가 두 번이 아님: {count_b}")
            if not (snapshots / "snapshot").exists() and not list(snapshots.rglob("snapshot-*.json")):
                raise VerificationError("WAR redeploy Snapshot 저장 경로에 결과가 없음")
            report = {
                "containerId": container_id,
                "dockerHostPid": host_pid,
                "tomcatJvmBefore": jvm_before,
                "tomcatJvmAfterUndeploy": jvm_after_undeploy,
                "tomcatJvmAfterRedeploy": jvm_after_redeploy,
                "warAInstanceId": status_a.get("currentInstanceId"),
                "warASnapshotInstanceId": snapshot_a.get("instanceId"),
                "warBInstanceId": status_b.get("currentInstanceId"),
                "warAAnalysisTerminalLogCount": count_a,
                "warABAnalysisTerminalLogCount": count_b,
                "externalServletTopology": external_topology,
                "undeployHttpStatus": removal_status,
                "sdkThreadPresentAfterUndeploy": False,
                "threadDumpCaptured": True,
                "tomcatLeakWarnings": leak_markers,
                "classLoaderGcProven": False,
                "limitations": "Thread 종료와 Tomcat 로그만 확인; ClassLoader GC는 증명하지 않음",
            }
            (self.output / "external-redeploy.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"EXTERNAL_WAR_B_PASS same_jvm=true current={status_b['currentInstanceId']} "
                  f"analyses_total={count_b} host={host_status}")
        finally:
            self.stop_owned_container(name, "external-redeploy")

    def verify_tomcat_runtime(self, name: str) -> str:
        self.docker("tomcat-version", ["exec", name, "catalina.sh", "version"])
        servlet_probe = (
            "printf 'System.out.println(jakarta.servlet.Servlet.class.getPackage().getSpecificationVersion());\\n"
            "/exit\\n' | jshell --class-path /usr/local/tomcat/lib/servlet-api.jar --feedback concise"
        )
        self.docker("tomcat-servlet-version", ["exec", name, "sh", "-lc", servlet_probe])
        output = (self.logs / "tomcat-servlet-version.log").read_text(encoding="utf-8")
        if "6.1" not in output:
            raise VerificationError("외부 Tomcat Servlet API가 6.1로 확인되지 않음")
        return "6.1"

    def wait_for_http(self, url: str, *, expected: tuple[int, ...] = (200,),
                      username: str | None = None, password: str | None = None,
                      deadline_seconds: int = 120) -> tuple[int, str, dict[str, str]]:
        deadline = time.monotonic() + deadline_seconds
        latest: tuple[int, str, dict[str, str]] = (0, "", {})
        while time.monotonic() < deadline:
            latest = self.http_request(url, username, password)
            if latest[0] in expected:
                return latest
            time.sleep(1)
        raise VerificationError(f"HTTP 준비 시간 초과: {url}, 마지막 상태={latest[0]}")

    def verify_host_http(self, port: int, context: str, *, host_security: bool,
                         username: str | None = None, password: str | None = None) -> None:
        base = f"http://127.0.0.1:{port}{context}"
        status, body, headers = self.wait_for_http(base + "/host/marker")
        payload = json.loads(body)
        if payload.get("marker") != "BOOT-COMPATIBILITY-HOST-READY":
            raise VerificationError(f"REST 표식 불일치: {payload}")
        if "application/json" not in headers.get("Content-Type", ""):
            raise VerificationError("REST 응답 Content-Type 불일치")
        view_status, view, view_headers = self.wait_for_http(base + "/host/view")
        if ("BOOT-COMPATIBILITY-HOST-READY" not in view or "${marker}" in view
                or "BOOT-COMPATIBILITY-JSP-USEBEAN-READY" not in view):
            raise VerificationError("JSP 모델 표식 렌더링 불일치")
        if "text/html" not in view_headers.get("Content-Type", ""):
            raise VerificationError("JSP 응답 Content-Type 불일치")
        unauth_status, _, _ = self.http_request(base + "/host/secure")
        if host_security:
            if unauth_status != 401:
                raise VerificationError(f"Host Security 익명 응답 불일치: {unauth_status}")
            auth_status, auth_body, _ = self.http_request(base + "/host/secure", username, password)
            if auth_status != 200 or "BOOT-COMPATIBILITY-HOST-SECURE" not in auth_body:
                raise VerificationError(f"Host Security 인증 요청 실패: {auth_status}")
        elif unauth_status != 200:
            raise VerificationError(f"Host Security 없는 호스트 경로 응답 불일치: {unauth_status}")
        print(f"HOST_HTTP_PASS context={context or '/'} rest={status} jsp={view_status} secure={unauth_status}")

    def read_analysis_status(self, port: int, context: str, *, username: str,
                              password: str, deadline_seconds: int = 120,
                              required_collectors: set[str] | None = None,
                              required_statuses: dict[str, set[str]] | None = None,
                              required_analysis_statuses: dict[str, set[str]] | None = None,
                              optional_statuses: dict[str, set[str]] | None = None,
                              allowed_reasons: dict[str, set[str]] | None = None,
                              expected_snapshot_instance_id: str | None = None) -> dict:
        url = f"http://127.0.0.1:{port}{context}/mapinboot/api/status"
        deadline = time.monotonic() + deadline_seconds
        latest: dict = {}
        while time.monotonic() < deadline:
            status, body, _ = self.http_request(url, username, password)
            if status == 200:
                latest = json.loads(body)
                if latest.get("phase") in ("COMPLETED", "PARTIAL", "FAILED"):
                    break
            time.sleep(1)
        else:
            raise VerificationError(f"SDK 분석 상태 대기 시간 초과: {latest}")
        status_directory = self.output / "status-results"
        status_directory.mkdir(parents=True, exist_ok=True)
        safe_context = context.strip("/").replace("/", "-") or "root"
        status_path = status_directory / f"{safe_context}-{port}.json"
        status_path.write_text(json.dumps(latest, indent=2, ensure_ascii=False), encoding="utf-8")
        validate_analysis_status(
            latest,
            required_collectors=required_collectors or {
                "starter-endpoint-mapping", "starter-servlet-registration", "starter-servlet-filter"},
            required_statuses=required_statuses,
            required_analysis_statuses=required_analysis_statuses,
            optional_statuses=optional_statuses,
            allowed_reasons=allowed_reasons,
            expected_snapshot_instance_id=expected_snapshot_instance_id,
        )
        return latest

    @staticmethod
    def wait_for_snapshot(snapshot_dir: Path, deadline_seconds: int = 120) -> dict:
        deadline = time.monotonic() + deadline_seconds
        while time.monotonic() < deadline:
            snapshots = sorted(snapshot_dir.rglob("snapshot-*.json"))
            if snapshots:
                snapshot = json.loads(snapshots[-1].read_text(encoding="utf-8"))
                if snapshot.get("instanceId") and snapshot.get("analysisStatus"):
                    return snapshot
            time.sleep(1)
        raise VerificationError("SDK 비웹 구성의 Snapshot 저장 대기 시간 초과")

    @staticmethod
    def verify_mvc_status_evidence(snapshot: dict, *,
                                   allow_external_registration_partial: bool = False,
                                   diagnostics: list[dict] | None = None) -> dict:
        statuses = snapshot.get("analysisStatus", {})
        required = {"starter-endpoint-mapping", "starter-servlet-registration", "starter-servlet-filter"}
        mismatched = {adapter for adapter in required
                      if statuses.get(adapter) != "READY"
                      and not (adapter == "starter-servlet-registration"
                               and allow_external_registration_partial
                               and statuses.get(adapter) == "PARTIAL")}
        if mismatched:
            raise VerificationError("필수 Endpoint·Servlet 수집 상태가 READY가 아님")
        if statuses.get("starter-servlet-registration") == "PARTIAL":
            explained = any(isinstance(item, dict)
                            and item.get("adapterId") == "starter-servlet-registration"
                            and isinstance(item.get("summary"), str) and item["summary"]
                            for item in diagnostics or [])
            if not explained:
                raise VerificationError("외부 Servlet 등록 PARTIAL에 진단 근거가 없음")
        source_evidence = {item.get("id") for item in snapshot.get("evidence", []) if isinstance(item, dict)}
        endpoints = [node for node in snapshot.get("nodes", [])
                     if node.get("type") == "ENDPOINT"
                     and node.get("attributes", {}).get("path") == "/mapinboot/api/status"
                     and node.get("attributes", {}).get("httpMethod") == "GET"]
        if not endpoints or any(not node.get("evidenceIds")
                                 or not set(node["evidenceIds"]).issubset(source_evidence) for node in endpoints):
            raise VerificationError("Status GET Endpoint Fact의 Evidence 연결이 없음")
        runtime = snapshot.get("runtimeArchitecture", {})
        components = runtime.get("components", [])
        runtime_evidence = {item.get("id") for item in runtime.get("evidence", []) if isinstance(item, dict)}
        handlers = [component for component in components
                    if component.get("kind") == "HANDLER_METHOD"
                    and "/mapinboot/api/status" in component.get("attributes", {}).get("mapping", "")]
        if (not handlers or any(not item.get("graphNodeIds") or not item.get("evidenceIds")
                                or not set(item["evidenceIds"]).issubset(runtime_evidence) for item in handlers)):
            raise VerificationError("Status Handler 등록 Component의 Graph·Evidence 연결이 없음")
        dispatchers = [component for component in components if component.get("kind") == "DISPATCHER_SERVLET"]
        servlet_registrations = [component for component in components
                                 if component.get("kind") == "SERVLET_REGISTRATION"]
        if not dispatchers or not servlet_registrations:
            raise VerificationError("실제 DispatcherServlet 또는 Servlet 등록 구성이 Snapshot에 없음")
        return {"statusEndpointFacts": len(endpoints), "statusHandlerMethods": len(handlers),
                "dispatcherServlets": len(dispatchers), "servletRegistrations": len(servlet_registrations)}

    def verify_zero_config_war(self, war_path: Path) -> None:
        if not war_path.is_file():
            raise VerificationError(f"무설정 WAR 없음: {war_path.relative_to(ROOT)}")
        with zipfile.ZipFile(war_path) as war:
            config_names = [name for name in war.namelist()
                            if name.startswith("WEB-INF/classes/")
                            and name.lower().endswith((".properties", ".yml", ".yaml"))]
            if not config_names:
                raise VerificationError("무설정 WAR에서 Host 설정 파일을 찾지 못함")
            sdk_settings = []
            for name in config_names:
                text = war.read(name).decode("utf-8-sig", errors="replace")
                if "mapinboot." in text.lower() or "mapinboot_" in text.lower():
                    sdk_settings.append(name)
            if sdk_settings:
                raise VerificationError(f"무설정 WAR에 SDK 설정이 포함됨: {sdk_settings}")

    def verify_zero_config_container(self, name: str, *, embedded: bool,
                                     snapshot_dir: Path) -> None:
        self.docker(f"zero-config-inspect-{name}", ["inspect", "--format",
                    "{{json .Config.Env}}|{{json .Config.Cmd}}|{{json .Config.Entrypoint}}|{{.Config.WorkingDir}}|{{json .Mounts}}",
                    name])
        fields = (self.logs / f"zero-config-inspect-{name}.log").read_text(encoding="utf-8").strip().split("|", 4)
        if len(fields) != 5:
            raise VerificationError(f"무설정 Container 실행 구성을 읽을 수 없음: {name}")
        env, command, entrypoint, workdir, mounts = (json.loads(fields[0]), json.loads(fields[1]),
                                                      json.loads(fields[2]), fields[3], json.loads(fields[4]))
        if env is None:
            env = []
        if command is None:
            command = []
        if entrypoint is None:
            entrypoint = []
        if any(not isinstance(values, list) or any(not isinstance(value, str) for value in values)
               for values in (env, command, entrypoint)):
            raise VerificationError(f"무설정 Container 환경·명령행 구조가 올바르지 않음: {name}")
        if any(str(value).upper().startswith("MAPINBOOT_") or "mapinboot." in str(value).lower()
               for value in [*env, *command, *entrypoint]):
            raise VerificationError(f"무설정 Container에 SDK 환경·명령행 설정이 있음: {name}")
        if any(str(value).startswith(("SPRING_PROFILES_ACTIVE=", "--spring.profiles.active"))
               for value in [*env, *command]):
            raise VerificationError(f"무설정 Container에서 Profile 설정이 발견됨: {name}")
        expected_target = ("/run-zero-config/mapinboot-data/snapshots" if embedded
                           else "/usr/local/tomcat/mapinboot-data/snapshots")
        matching_mounts = [mount for mount in mounts
                           if mount.get("Destination") == expected_target and mount.get("Type") == "bind"]
        if not matching_mounts or not snapshot_dir.is_dir():
            raise VerificationError(f"무설정 Snapshot 경로가 격리되지 않음: {name}")
        if embedded and workdir != "/run-zero-config":
            raise VerificationError(f"무설정 embedded working directory 불일치: {workdir}")

    @staticmethod
    def verify_zero_config_identity(status: dict, snapshot: dict) -> None:
        if (status.get("currentSnapshotId") != snapshot.get("snapshotId")
                or status.get("currentInstanceId") != snapshot.get("instanceId")):
            raise VerificationError("무설정 현재 분석과 저장 Snapshot 식별자가 일치하지 않음")
        if (status.get("persistedSnapshotPresent") is not True
                or status.get("persistedSnapshotId") != snapshot.get("snapshotId")
                or status.get("persistedSnapshotInstanceId") != snapshot.get("instanceId")):
            raise VerificationError("무설정 보존 Snapshot 식별자가 실제 파일과 일치하지 않음")

    def stop_owned_container(self, name: str, label: str) -> None:
        container_id, _ = self.container_identity(name)
        self.save_container_logs(name, label)
        self.docker(f"stop-{label}", ["stop", "--time", "15", container_id], check=False)
        self.docker(f"remove-{label}", ["rm", container_id])
        print(f"CONTAINER_REMOVED label={label} id={container_id}")

    def runtime_smoke(self) -> None:
        username, password = "host-viewer", "fixture-only-password"
        control = self.output / "maven" / "control" / "boot-compatibility-consumer-exec.war"
        secured = self.output / "maven" / "security-host-security" / "boot-compatibility-consumer-exec.war"
        control_snapshots = self.output / "snapshots" / f"embedded-control-{uuid.uuid4().hex[:8]}"
        name, port, _ = self.start_embedded(control, sdk_enabled=False, web_enabled=False,
                                            host_security=False, context_path="",
                                            snapshot_dir=control_snapshots, label="embedded-control")
        try:
            self.verify_host_http(port, "", host_security=False)
            api_status, _, _ = self.http_request(f"http://127.0.0.1:{port}/mapinboot/api/status")
            if api_status != 404:
                raise VerificationError(f"SDK 미포함 대조군에 상태 API가 존재: {api_status}")
        finally:
            self.stop_owned_container(name, "embedded-control")

        host_security_control = self.output / "maven" / "host-security" / "boot-compatibility-consumer-exec.war"
        name, port, _ = self.start_embedded(host_security_control, sdk_enabled=False, web_enabled=False,
                                            host_security=True, context_path="",
                                            snapshot_dir=self.output / "snapshots" / "host-security-control",
                                            label="embedded-host-security-control")
        try:
            self.verify_host_http(port, "", host_security=True,
                                  username=username, password=password)
            api_status, _, _ = self.http_request(
                f"http://127.0.0.1:{port}/mapinboot/api/status", username, password)
            if api_status != 404:
                raise VerificationError(f"SDK 미포함 Host Security 대조군 API 상태 불일치: {api_status}")
        finally:
            self.stop_owned_container(name, "embedded-host-security-control")

        sdk_without_host = self.output / "maven" / "security" / "boot-compatibility-consumer-exec.war"
        no_host_snapshots = self.output / "snapshots" / "embedded-security-without-host"
        name, port, _ = self.start_embedded(sdk_without_host, sdk_enabled=True, web_enabled=False,
                                            host_security=False, context_path="",
                                            snapshot_dir=no_host_snapshots,
                                            label="embedded-security-without-host")
        try:
            self.verify_host_http(port, "", host_security=False)
            api_status, _, _ = self.http_request(f"http://127.0.0.1:{port}/mapinboot/api/status")
            if api_status != 404:
                raise VerificationError(f"SDK Security·Host Security 미포함 API 상태 불일치: {api_status}")
            snapshot = self.wait_for_snapshot(no_host_snapshots)
            print(f"OPTIONAL_SECURITY_PASS host_security=false sdk_security=true "
                  f"instance={snapshot['instanceId']} persisted=true")
        finally:
            self.stop_owned_container(name, "embedded-security-without-host")

        sdk_snapshots = self.output / "snapshots" / f"embedded-sdk-{uuid.uuid4().hex[:8]}"
        for attempt in ("first", "second"):
            name, port, _ = self.start_embedded(secured, sdk_enabled=True, web_enabled=True,
                                                host_security=True, context_path="",
                                                snapshot_dir=sdk_snapshots, label=f"embedded-sdk-{attempt}")
            try:
                self.verify_host_http(port, "", host_security=True,
                                      username=username, password=password)
                status = self.read_analysis_status(
                    port, "", username=username, password=password,
                    optional_statuses=SECURITY_ANALYSIS_OPTIONAL_STATUSES,
                    allowed_reasons=SECURITY_ANALYSIS_ALLOWED_REASONS)
                snapshot_url = f"http://127.0.0.1:{port}/mapinboot/api/snapshot"
                snapshot_status, snapshot_body, _ = self.http_request(snapshot_url, username, password)
                if snapshot_status != 200:
                    raise VerificationError(f"보존 Snapshot API 상태 불일치: {snapshot_status}")
                snapshot = json.loads(snapshot_body)
                evidence_count = self.verify_principal_snapshot(snapshot)
                if status.get("collectionStatuses", {}).get("security-principal-usage") != "READY":
                    raise VerificationError("Java21 Principal 수집 상태가 READY가 아님")
                print(f"JAVA21_ANALYSIS_PASS attempt={attempt} class=Java21PrincipalCallSite "
                      f"apis=4 evidence_refs={evidence_count}")
                print(f"SDK_ANALYSIS_PASS attempt={attempt} phase={status['phase']} "
                      f"current={status.get('currentInstanceId')} persisted={status.get('persistedSnapshotInstanceId')} "
                      f"snapshot_http={snapshot_status}")
                if attempt == "first":
                    first_status = status
                else:
                    if not status.get("persistedSnapshotPresent"):
                        raise VerificationError("두 번째 실행에서 보존 Snapshot 복원이 확인되지 않음")
                    if status.get("persistedSnapshotInstanceId") != first_status.get("currentInstanceId"):
                        raise VerificationError("보존 Snapshot의 이전 실행 Instance ID 불일치")
                    if status.get("currentInstanceId") == status.get("persistedSnapshotInstanceId"):
                        raise VerificationError("현재 실행과 복원 Snapshot Instance ID 구분 실패")
                    if snapshot.get("instanceId") != status.get("persistedSnapshotInstanceId"):
                        raise VerificationError("Snapshot API와 상태 API의 보존본 식별자 불일치")
            finally:
                self.stop_owned_container(name, f"embedded-sdk-{attempt}")

        app_base = self.output / "tomcat" / f"webapps-{uuid.uuid4().hex[:8]}"
        app_base.mkdir(parents=True)
        shutil.copy2(self.output / "maven" / "control" / "boot-compatibility-consumer.war",
                     app_base / "ROOT.war")
        shutil.copy2(self.output / "gradle" / "control" / "libs" / "boot-compatibility-consumer.war",
                     app_base / "compat.war")
        name, port, pid = self.start_external(app_base, label="external-control")
        try:
            servlet_version = self.verify_tomcat_runtime(name)
            self.verify_host_http(port, "", host_security=False)
            self.verify_host_http(port, "/compat", host_security=False)
            print(f"TOMCAT_EXTERNAL_PASS jvm_pid={pid} tomcat=11.0.30 servlet={servlet_version} "
                  "root=ROOT.war named=compat.war")
        finally:
            self.stop_owned_container(name, "external-control")

        self.browser_smoke()
        self.zero_configuration_smoke()

    def zero_configuration_smoke(self) -> None:
        username, password = "host-viewer", "fixture-only-password"
        wrong_role_user, wrong_role_password = "host-readonly", "fixture-readonly-password"
        ready_collectors = {
            "starter-endpoint-mapping": {"READY"},
            "starter-servlet-registration": {"READY"},
            "starter-servlet-filter": {"READY"},
            "starter-servlet-listener": {"READY"},
        }
        allowed_statuses = WEB_RUNTIME_OPTIONAL_STATUSES
        allowed_reasons = WEB_RUNTIME_ALLOWED_REASONS
        report = []
        embedded_cases = (
            ("zero-maven-embedded-root", "maven", "security-host-security", "", True, True),
            ("zero-gradle-embedded-named", "gradle", "starter-host-security", "/tenant", True, False),
            ("zero-maven-embedded-no-host-security", "maven", "starter", "", False, False),
        )
        for label, tool, variant, context_path, host_security, sdk_security in embedded_cases:
            war = (self.output / "maven" / variant / "boot-compatibility-consumer-exec.war"
                   if tool == "maven" else self.output / "gradle" / variant / "libs"
                   / "boot-compatibility-consumer-exec.war")
            self.verify_zero_config_war(war)
            snapshot_dir = self.new_zero_snapshot_directory(label)
            name, port, _ = self.start_embedded(
                war, sdk_enabled=True, web_enabled=True, host_security=host_security,
                context_path=context_path, snapshot_dir=snapshot_dir, label=label, zero_config=True)
            try:
                self.verify_zero_config_container(name, embedded=True, snapshot_dir=snapshot_dir)
                self.verify_host_http(port, context_path, host_security=host_security,
                                      username=username, password=password)
                status_url = f"http://127.0.0.1:{port}{context_path}/mapinboot/api/status"
                if host_security:
                    required_statuses = dict(ready_collectors)
                    if sdk_security:
                        required_statuses["security-principal-usage"] = {"READY"}
                    status = self.read_analysis_status(
                        port, context_path, username=username, password=password,
                        required_statuses=required_statuses,
                        required_analysis_statuses={"starter-servlet-structure": {"READY"}},
                        optional_statuses=allowed_statuses, allowed_reasons=allowed_reasons)
                    anonymous_status, _, _ = self.http_request(status_url)
                    wrong_role_status, _, _ = self.http_request(
                        status_url, wrong_role_user, wrong_role_password)
                    if (anonymous_status != 401 or wrong_role_status != 403
                            or status.get("authMode") not in (None, "HOST")):
                        raise VerificationError(
                            f"무설정 HOST 접근 정책 불일치: anonymous={anonymous_status}, wrong-role={wrong_role_status}")
                    api_status, api_body, _ = self.http_request(
                        status_url.replace("/api/status", "/api/snapshot"), username, password)
                    if api_status != 200:
                        raise VerificationError(f"무설정 Snapshot API 접근 실패: {api_status}")
                    snapshot = json.loads(api_body)
                    self.verify_zero_config_identity(status, snapshot)
                else:
                    denied, _, _ = self.http_request(status_url)
                    if denied not in (401, 403):
                        raise VerificationError(f"Host Security 없는 무설정 API가 차단되지 않음: {denied}")
                    snapshot = self.wait_for_snapshot(snapshot_dir)
                disk_snapshot = self.wait_for_snapshot(snapshot_dir)
                if (disk_snapshot.get("snapshotId") != snapshot.get("snapshotId")
                        or disk_snapshot.get("instanceId") != snapshot.get("instanceId")):
                    raise VerificationError("무설정 API와 격리된 기본 Snapshot 파일이 다름")
                mvc_evidence = self.verify_mvc_status_evidence(snapshot)
                principal_evidence = (self.verify_principal_snapshot(snapshot) if sdk_security else 0)
                report.append({"label": label, "tool": tool, "variant": variant,
                               "deployment": "embedded", "contextPath": context_path or "/",
                               "hostSecurity": host_security, "apiStatus": "AUTHORIZED" if host_security else denied,
                               "instanceId": snapshot["instanceId"], "snapshotId": snapshot["snapshotId"],
                               "mvcEvidence": mvc_evidence, "principalEvidenceRefs": principal_evidence})
                print(f"ZERO_CONFIG_PASS label={label} tool={tool} deployment=embedded "
                      f"context={context_path or '/'} host_security={str(host_security).lower()} "
                      f"instance={snapshot['instanceId']} principal_refs={principal_evidence}")
            finally:
                self.stop_owned_container(name, label)

        external_cases = (
            ("zero-maven-external-root", "maven", "security-host-security", "ROOT.war", "", True, True),
            ("zero-gradle-external-named", "gradle", "starter-host-security", "compat.war", "/compat", True, False),
        )
        for label, tool, variant, war_name, context_path, host_security, sdk_security in external_cases:
            source = (self.output / "maven" / variant / "boot-compatibility-consumer.war"
                      if tool == "maven" else self.output / "gradle" / variant / "libs"
                      / "boot-compatibility-consumer.war")
            self.verify_zero_config_war(source)
            app_base = self.output / "tomcat" / label
            app_base.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, app_base / war_name)
            snapshot_dir = self.new_zero_snapshot_directory(label)
            name, port, _ = self.start_external(
                app_base, label=label, sdk_enabled=True, snapshot_dir=snapshot_dir, zero_config=True)
            try:
                self.verify_zero_config_container(name, embedded=False, snapshot_dir=snapshot_dir)
                self.verify_tomcat_runtime(name)
                self.verify_host_http(port, context_path, host_security=True,
                                      username=username, password=password)
                required_statuses = dict(ready_collectors)
                required_statuses["starter-servlet-registration"] = {"READY", "PARTIAL"}
                required_statuses.pop("starter-servlet-listener")
                if sdk_security:
                    required_statuses["security-principal-usage"] = {"READY"}
                status = self.read_analysis_status(
                    port, context_path, username=username, password=password,
                    required_statuses=required_statuses,
                    optional_statuses=allowed_statuses, allowed_reasons=allowed_reasons)
                status_url = f"http://127.0.0.1:{port}{context_path}/mapinboot/api/status"
                anonymous_status, _, _ = self.http_request(status_url)
                wrong_role_status, _, _ = self.http_request(status_url, wrong_role_user, wrong_role_password)
                if anonymous_status != 401 or wrong_role_status != 403:
                    raise VerificationError(
                        f"무설정 외부 WAR HOST 접근 정책 불일치: anonymous={anonymous_status}, wrong-role={wrong_role_status}")
                api_status, api_body, _ = self.http_request(
                    status_url.replace("/api/status", "/api/snapshot"), username, password)
                if api_status != 200:
                    raise VerificationError(f"무설정 외부 WAR Snapshot API 접근 실패: {api_status}")
                snapshot = json.loads(api_body)
                self.verify_zero_config_identity(status, snapshot)
                disk_snapshot = self.wait_for_snapshot(snapshot_dir)
                if (disk_snapshot.get("snapshotId") != snapshot.get("snapshotId")
                        or disk_snapshot.get("instanceId") != snapshot.get("instanceId")):
                    raise VerificationError("무설정 외부 WAR 기본 Snapshot 파일 불일치")
                mvc_evidence = self.verify_mvc_status_evidence(
                    snapshot, allow_external_registration_partial=True,
                    diagnostics=status.get("diagnostics", []))
                principal_evidence = (self.verify_principal_snapshot(snapshot) if sdk_security else 0)
                report.append({"label": label, "tool": tool, "variant": variant,
                               "deployment": "external", "contextPath": context_path or "/",
                               "hostSecurity": True, "apiStatus": "AUTHORIZED",
                               "instanceId": snapshot["instanceId"], "snapshotId": snapshot["snapshotId"],
                               "mvcEvidence": mvc_evidence, "principalEvidenceRefs": principal_evidence})
                print(f"ZERO_CONFIG_PASS label={label} tool={tool} deployment=external "
                      f"context={context_path or '/'} instance={snapshot['instanceId']} "
                      f"principal_refs={principal_evidence}")
            finally:
                self.stop_owned_container(name, label)
        (self.output / "zero-config-report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"ZERO_CONFIG_MATRIX_PASS scenarios={len(report)} evidence="
              f"{(self.output / 'zero-config-report.json').relative_to(ROOT)}")

    def browser_smoke(self) -> None:
        username = "host-viewer"
        password = "fixture-only-password"
        login_password = "fixture-browser-password"
        embedded_war = self.output / "maven" / "security-host-security" / "boot-compatibility-consumer-exec.war"
        external_war = self.output / "maven" / "security-host-security" / "boot-compatibility-consumer.war"
        if not embedded_war.is_file() or not external_war.is_file():
            raise VerificationError("Browser scenario WARs are missing; run the strict build matrix first")

        containers: list[tuple[str, str]] = []
        targets: list[dict[str, str | bool]] = []
        try:
            for label, context_path in (("browser-embedded-root", ""), ("browser-embedded-nonroot", "/tenant")):
                name, port, _ = self.start_embedded(
                    embedded_war, sdk_enabled=True, web_enabled=True, host_security=True,
                    context_path=context_path,
                    snapshot_dir=self.output / "snapshots" / f"{label}-{uuid.uuid4().hex[:8]}",
                    label=label, auth_mode="PASSWORD", password=login_password, profile="develop")
                containers.append((name, label))
                self.verify_host_http(port, context_path, host_security=True,
                                      username=username, password=password)
                targets.append({"name": label, "authority": f"{name}:8080", "contextPath": context_path,
                                "authMode": "PASSWORD", "develop": True})

            for label, context_path, war_name in (
                    ("browser-external-root", "", "ROOT.war"),
                    ("browser-external-named", "/compat", "compat.war")):
                app_base = self.output / "tomcat" / f"{label}-{uuid.uuid4().hex[:8]}"
                app_base.mkdir(parents=True)
                shutil.copy2(external_war, app_base / war_name)
                snapshots = self.output / "snapshots" / f"{label}-{uuid.uuid4().hex[:8]}"
                name, port, _ = self.start_external(
                    app_base, label=label, sdk_enabled=True, snapshot_dir=snapshots)
                containers.append((name, label))
                self.verify_tomcat_runtime(name)
                self.verify_host_http(port, context_path, host_security=True,
                                      username=username, password=password)
                targets.append({"name": label, "authority": f"{name}:8080", "contextPath": context_path,
                                "authMode": "HOST", "develop": False})

            target_path = self.output / "browser-targets.json"
            target_path.write_text(json.dumps(targets, ensure_ascii=False, indent=2), encoding="utf-8")
            browser_name = f"{self.project}-browser-{uuid.uuid4().hex[:6]}"
            script = ("npm install --prefix /tmp/bootcompat-playwright playwright@1.66.0 --no-audit --no-fund "
                      "&& NODE_PATH=/tmp/bootcompat-playwright/node_modules node "
                      f"/workspace/verification/boot-compatibility/browser-smoke.cjs "
                      f"/workspace/build/boot-compatibility/runs/{self.run_id}/browser-targets.json")
            result = self.command("browser-smoke", [
                "docker", "run", "--rm", "--name", browser_name, "--network", self.network,
                "--label", f"mapinboot.test.run={self.run_id}",
                "--label", "mapinboot.test.owner=boot-compatibility-fixture",
                "--mount", f"type=bind,source={ROOT.as_posix()},target=/workspace,readonly",
                "--entrypoint", "sh", IMAGES["browser"], "-lc", script])
            if result.returncode != 0:
                raise VerificationError("Pinned Playwright browser matrix failed")
            log = (self.logs / "browser-smoke.log").read_text(encoding="utf-8", errors="replace")
            marker = next((line.removeprefix("BROWSER_SMOKE_PASS ") for line in log.splitlines()
                           if line.startswith("BROWSER_SMOKE_PASS ")), None)
            if marker is None:
                raise VerificationError("Browser process exited without its path, API and worker evidence")
            (self.output / "browser-report.json").write_text(marker + "\n", encoding="utf-8")
            print(f"BROWSER_SMOKE_PASS targets={len(targets)} report={self.output.relative_to(ROOT) / 'browser-report.json'}")
        finally:
            for name, label in reversed(containers):
                self.stop_owned_container(name, label)

    def capture_and_remove_docker(self) -> None:
        if not self.resources.is_file():
            raise VerificationError("실행 소유 Docker 기록이 없어 정리 불가")
        try:
            record = json.loads(self.resources.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as error:
            raise VerificationError("실행 소유 Docker 기록을 읽을 수 없음") from error
        if record.get("runId") != self.run_id:
            raise VerificationError("실행 소유 Docker 기록 run ID 불일치")
        recorded_containers = {item.get("id"): item for item in record.get("containers", [])
                               if isinstance(item, dict) and item.get("id")}
        for container_id, item in sorted(recorded_containers.items()):
            inspected = subprocess.run(["docker", "inspect", "--format",
                                         '{{.Id}}|{{.Name}}|{{.State.Running}}|{{index .Config.Labels "mapinboot.test.run"}}|{{index .Config.Labels "mapinboot.test.owner"}}',
                                         container_id], capture_output=True, text=True, check=False)
            if inspected.returncode != 0:
                continue
            values = inspected.stdout.strip().split("|")
            if len(values) > 1:
                values[1] = values[1].lstrip("/")
            if (len(values) != 5 or values[0] != container_id or values[1] != item.get("name")
                    or values[3:] != [self.run_id, "boot-compatibility-fixture"]):
                raise VerificationError(f"기록된 컨테이너 ID·이름·Label 불일치: {container_id}")
            if values[2] == "true":
                self.docker(f"cleanup-container-stop-{container_id[:12]}",
                            ["stop", "--time", "15", container_id])
            self.docker(f"cleanup-container-remove-{container_id[:12]}", ["rm", container_id])
        for kind, resource in (("network", record["network"]), ("volume", record["mavenCache"])):
            name = resource["name"] if isinstance(resource, dict) else resource
            inspected = subprocess.run(["docker", kind, "inspect", name], capture_output=True, text=True)
            if inspected.returncode != 0:
                continue
            label = subprocess.run(["docker", kind, "inspect", "--format",
                                    '{{index .Labels "mapinboot.test.run"}}|{{index .Labels "mapinboot.test.owner"}}',
                                    name], capture_output=True, text=True, check=False)
            if label.returncode != 0 or label.stdout.strip() != f"{self.run_id}|boot-compatibility-fixture":
                raise VerificationError(f"정리 대상 Docker Label 불일치: {kind} {name}")
            if kind == "network" and isinstance(resource, dict):
                actual_id = subprocess.run(["docker", "network", "inspect", "--format", "{{.Id}}", name],
                                           capture_output=True, text=True, check=False)
                if actual_id.returncode != 0 or actual_id.stdout.strip() != resource["id"]:
                    raise VerificationError(f"정리 대상 Docker ID 불일치: {kind} {name}")
            if isinstance(resource, dict) and resource.get("labels") != {
                    "mapinboot.test.run": self.run_id,
                    "mapinboot.test.owner": "boot-compatibility-fixture"}:
                raise VerificationError(f"기록된 Docker Label이 일치하지 않음: {kind} {name}")
            self.docker(f"cleanup-{kind}", [kind, "rm", name])
        after = self.save_docker_inventory("after")
        print(f"CLEANUP_PASS run-id={self.run_id}")
        try:
            before = load_docker_inventory(self.baseline)
            pinned_ids = set()
            for image in IMAGES.values():
                result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                                        capture_output=True, text=True, check=False)
                if result.returncode == 0 and result.stdout.strip():
                    pinned_ids.add(result.stdout.strip())
            preservation = compare_docker_inventories(
                before, after, run_id=self.run_id, allowed_image_ids=pinned_ids)
        except VerificationError as error:
            preservation = {"status": "BLOCKED", "reason": str(error)}
        preservation_path = self.output / "docker-preservation.json"
        preservation_path.write_text(json.dumps(preservation, indent=2, ensure_ascii=False), encoding="utf-8")
        if preservation["status"] != "PASS":
            print(f"PRESERVATION_FAIL run-id={self.run_id} evidence={preservation_path.relative_to(ROOT)} "
                  f"result={json.dumps(preservation, sort_keys=True)}")
            raise VerificationError("Docker 보존 판정 실패 또는 기준선 미확인; 기존 리소스는 복구·삭제하지 않음")
        print(f"PRESERVATION_PASS run-id={self.run_id} evidence={preservation_path.relative_to(ROOT)} "
              f"result={json.dumps(preservation, sort_keys=True)}")

    def publish_sdk(self, skip_publish: bool = False) -> None:
        if not skip_publish:
            gradle = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
            self.command("publish-sdk", [str(gradle), "--no-daemon", "--console=plain",
                                          "publishAllPublicationsToBuildLocalRepository",
                                          f"-PreleaseVersion={SDK_VERSION}"])
        source = ROOT / "build" / "repository" / "io" / "github" / "khuoo4603"
        if not source.is_dir():
            raise VerificationError("로컬 게시 결과에 SDK Group 디렉터리가 없음")
        destination = self.repository / "io" / "github" / "khuoo4603"
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            source_files = {item.relative_to(source).as_posix(): sha256(item)
                            for item in source.rglob("*") if item.is_file()}
            copied_files = {item.relative_to(destination).as_posix(): sha256(item)
                            for item in destination.rglob("*") if item.is_file()}
            if source_files != copied_files:
                raise VerificationError("같은 run-id의 격리 SDK 저장소가 현재 게시본과 다름. 새 run-id 필요")
        else:
            shutil.copytree(source, destination)
        prior_path = self.output / "sdk-published-hashes.json"
        prior = json.loads(prior_path.read_text(encoding="utf-8")) if prior_path.is_file() else {}
        record = {}
        for artifact in ("map-in-boot-core", "map-in-boot-starter", "map-in-boot-security"):
            version_dir = destination / artifact / SDK_VERSION
            metadata = version_dir / "maven-metadata.xml"
            if not metadata.is_file():
                raise VerificationError(f"{artifact} 게시 metadata가 없음")
            entries = ET.parse(metadata).getroot().find("versioning/snapshotVersions")
            versions = {} if entries is None else {
                (entry.findtext("extension"), entry.findtext("classifier")): entry.findtext("value")
                for entry in entries.findall("snapshotVersion")
            }
            main_value = versions.get(("jar", None))
            source_value = versions.get(("jar", "sources"))
            javadoc_value = versions.get(("jar", "javadoc"))
            pom_value = versions.get(("pom", None))
            module_value = versions.get(("module", None))
            if not all((main_value, source_value, javadoc_value, pom_value, module_value)):
                raise VerificationError(f"{artifact} 현재 Snapshot metadata에 필요한 좌표가 없음")
            main_jar = version_dir / f"{artifact}-{main_value}.jar"
            source_jar = version_dir / f"{artifact}-{source_value}-sources.jar"
            javadoc_jar = version_dir / f"{artifact}-{javadoc_value}-javadoc.jar"
            pom = version_dir / f"{artifact}-{pom_value}.pom"
            module = version_dir / f"{artifact}-{module_value}.module"
            current_files = (main_jar, source_jar, javadoc_jar, pom, module)
            if not all(path.is_file() for path in current_files):
                raise VerificationError(f"{artifact} metadata가 가리키는 게시 파일이 없음")
            source_dir = source / artifact / SDK_VERSION
            source_files = {item.name: sha256(item) for item in source_dir.iterdir() if item.is_file()}
            local_files = {item.name: sha256(item) for item in version_dir.iterdir() if item.is_file()}
            if source_files != local_files:
                raise VerificationError(f"{artifact} 게시소 POM/module/JAR 메타데이터 불일치")
            details = {
                "jar": main_jar.name,
                "sha256": sha256(main_jar),
                "sourcesJar": source_jar.name,
                "javadocJar": javadoc_jar.name,
                "pom": pom.name,
                "pomSha256": sha256(pom),
                "module": module.name,
                "moduleSha256": sha256(module),
                "snapshotMetadata": metadata.name,
                "snapshotMetadataSha256": sha256(metadata),
            }
            old = prior.get(artifact, {})
            if old.get("sha256") and old["sha256"] != details["sha256"]:
                raise VerificationError("현재 SDK 게시본이 이전 run별 provenance와 다름. 새 run-id 필요")
            record[artifact] = details
        starter = record["map-in-boot-starter"]
        starter_jar = destination / "map-in-boot-starter" / SDK_VERSION / starter["jar"]
        with zipfile.ZipFile(starter_jar) as archive:
            entry = "META-INF/map-in-boot-version.properties"
            if entry not in archive.namelist():
                raise VerificationError("Starter JAR에 SDK version resource가 없음")
            if f"sdk.version={SDK_VERSION}" not in archive.read(entry).decode("utf-8").splitlines():
                raise VerificationError("Starter JAR의 SDK version resource가 게시 좌표와 다름")
        (self.output / "sdk-published-hashes.json").write_text(
            json.dumps(record, indent=2), encoding="utf-8")
        print(f"SDK_PUBLICATION_METADATA_PASS version={SDK_VERSION} artifacts=3 "
              f"starter-version-resource=true source={destination}")

    @staticmethod
    def profiles_for(variant: str) -> list[str]:
        starter, security, host = VARIANTS[variant]
        profiles = []
        if security:
            profiles.append("sdk-security")
        elif starter:
            profiles.append("sdk-starter")
        if host:
            profiles.append("host-security")
        return profiles

    def dependency_reports(self) -> None:
        report_dir = self.output / "dependency-reports"
        report_dir.mkdir(parents=True, exist_ok=True)
        docker_root = ROOT.as_posix()
        docker_repository = self.repository.as_posix().replace(docker_root, "/workspace", 1)
        report_root = report_dir.as_posix().replace(docker_root, "/workspace", 1)
        gradle_home = self.output / "gradle-home"
        gradle_env = os.environ.copy()
        gradle_env["GRADLE_USER_HOME"] = str(gradle_home)
        gradle = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
        gradle_base = [str(gradle), "--no-daemon", "--console=plain", "-p", str(FIXTURE),
                       f"-PsdkVersion={SDK_VERSION}", f"-PsdkRepository={self.repository.as_uri()}"]
        insight_targets = {
            "control": [("runtimeClasspath", "spring-boot-autoconfigure"),
                        ("runtimeClasspath", "spring-context"),
                        ("runtimeClasspath", "jackson-databind"),
                        ("providedRuntime", "tomcat-embed-core"),
                        ("compileClasspath", "jakarta.servlet-api")],
            "host-security": [("runtimeClasspath", "spring-security-web")],
            "starter": [("runtimeClasspath", "spring-boot-autoconfigure"),
                        ("runtimeClasspath", "spring-context"),
                        ("runtimeClasspath", "jackson-databind")],
            "starter-host-security": [("runtimeClasspath", "spring-security-web")],
            "security": [("compileClasspath", "spring-security-web"),
                         ("runtimeClasspath", "asm"),
                         ("runtimeClasspath", "classgraph"),
                         ("runtimeClasspath", "easy-rules-core")],
            "security-host-security": [("runtimeClasspath", "spring-security-web"),
                                       ("runtimeClasspath", "asm"),
                                       ("runtimeClasspath", "classgraph"),
                                       ("runtimeClasspath", "easy-rules-core")],
        }
        for variant in VARIANTS:
            profiles = self.profiles_for(variant)
            profile_args = ["-P" + ",".join(profiles)] if profiles else []
            effective = f"{report_root}/maven-effective-{variant}.xml"
            tree = f"{report_root}/maven-tree-{variant}.txt"
            docker_args = ["run", "--rm", "--network", self.network,
                           "--label", f"mapinboot.test.run={self.run_id}",
                           "--label", "mapinboot.test.owner=boot-compatibility-fixture",
                           "--mount", f"type=bind,source={docker_root},target=/workspace",
                           "--mount", f"type=volume,source={self.maven_cache},target=/root/.m2/repository",
                           "--workdir", "/workspace", "--entrypoint", "mvn", IMAGES["maven"],
                           "-B", "-ntp", "-U", "-f", "/workspace/verification/boot-compatibility/pom.xml",
                           f"-Dsdk.version={SDK_VERSION}", f"-Dsdk.repository=file://{docker_repository}",
                           "org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom",
                           f"-Doutput={effective}",
                           "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree",
                           "-Dverbose", "-DoutputType=text", f"-DoutputFile={tree}", *profile_args]
            self.docker(f"maven-deps-{variant}", docker_args)
            for report in (report_dir / f"maven-effective-{variant}.xml",
                           report_dir / f"maven-tree-{variant}.txt"):
                if not report.is_file() or report.stat().st_size == 0:
                    raise VerificationError(f"Maven {variant} 의존성 보고서가 비어 있음: {report.name}")

            starter, security, host = VARIANTS[variant]
            properties = [f"-PsdkStarter={str(starter or security).lower()}",
                          f"-PsdkSecurity={str(security).lower()}",
                          f"-PhostSecurity={str(host).lower()}"]
            gradle_report_dir = report_dir / f"gradle-{variant}"
            self.command(f"gradle-report-{variant}",
                         [*gradle_base, "writeBootcompatDependencyReports",
                          f"-PbootcompatReportDir={gradle_report_dir.as_posix()}", *properties],
                         cwd=ROOT, env=gradle_env)
            for configuration in ("compileClasspath", "runtimeClasspath", "providedRuntime"):
                report = gradle_report_dir / f"{configuration}.json"
                if not report.is_file() or report.stat().st_size == 0:
                    raise VerificationError(f"Gradle {variant} resolved dependency report missing: {report.name}")
            for configuration in ("compileClasspath", "runtimeClasspath", "providedRuntime"):
                self.command(f"gradle-deps-{variant}-{configuration}",
                             [*gradle_base, "dependencies", "--configuration", configuration, *properties],
                             cwd=ROOT, env=gradle_env)
            for configuration, dependency in insight_targets[variant]:
                self.command(f"gradle-insight-{variant}-{dependency}",
                             [*gradle_base, "dependencyInsight", "--dependency", dependency,
                              "--configuration", configuration, *properties],
                             cwd=ROOT, env=gradle_env)

        required_modules = {
            "org.springframework.boot:spring-boot-starter-webmvc",
            "org.springframework:spring-context",
            "org.apache.tomcat.embed:tomcat-embed-core",
            "jakarta.servlet:jakarta.servlet-api",
            "tools.jackson.core:jackson-databind",
        }
        expected_host_versions = {
            "org.springframework.boot:spring-boot-starter-webmvc": "4.0.9",
            "org.springframework:spring-context": "7.0.10",
            "org.apache.tomcat.embed:tomcat-embed-core": "11.0.27",
            "jakarta.servlet:jakarta.servlet-api": "6.1.0",
            "tools.jackson.core:jackson-databind": "3.1.7",
        }
        sdk_additions = {
            "io.github.khuoo4603:map-in-boot-core", "io.github.khuoo4603:map-in-boot-starter",
            "io.github.khuoo4603:map-in-boot-security", "org.jeasy:easy-rules-core",
            "org.ow2.asm:asm", "io.github.classgraph:classgraph",
            "io.github.classgraph:classgraph-base", "io.github.classgraph:classgraph-classpath",
            "io.github.classgraph:classgraph-vfs",
        }
        maven_graphs = {}
        gradle_graphs = {}
        selected_evidence = {}
        for variant in VARIANTS:
            maven_tree = report_dir / f"maven-tree-{variant}.txt"
            maven_graphs[variant], maven_decisions = read_maven_dependency_tree(maven_tree)
            effective = report_dir / f"maven-effective-{variant}.xml"
            try:
                ET.parse(effective)
            except (OSError, ET.ParseError) as error:
                raise VerificationError(f"Maven {variant} effective POM을 파싱할 수 없음") from error
            gradle_graphs[variant] = []
            for configuration in ("compileClasspath", "runtimeClasspath", "providedRuntime"):
                gradle_graphs[variant].extend(read_gradle_dependency_report(
                    report_dir / f"gradle-{variant}" / f"{configuration}.json"))
            selected_evidence[variant] = {
                "mavenTreeDecisions": maven_decisions,
                "mavenEffectivePomSha256": sha256(effective),
                "mavenTreeSha256": sha256(maven_tree),
                "gradleReports": {
                    configuration: sha256(report_dir / f"gradle-{variant}" / f"{configuration}.json")
                    for configuration in ("compileClasspath", "runtimeClasspath", "providedRuntime")
                },
            }

        comparisons = []
        for variant, (starter, security, host) in VARIANTS.items():
            control_variant = "host-security" if host else "control"
            permitted_additions = sdk_additions if security else {
                "io.github.khuoo4603:map-in-boot-core", "io.github.khuoo4603:map-in-boot-starter",
                "org.ow2.asm:asm",
            } if starter else set()
            for tool, graphs in (("maven", maven_graphs), ("gradle", gradle_graphs)):
                result = compare_dependency_graphs(
                    graphs[control_variant], graphs[variant], required_modules=required_modules,
                    allowed_additions=permitted_additions)
                selected = {f"{item['group']}:{item['artifact']}": item["version"]
                            for item in graphs[control_variant]}
                wrong_versions = {module: {"expected": version, "selected": selected.get(module)}
                                  for module, version in expected_host_versions.items()
                                  if selected.get(module) != version}
                if wrong_versions:
                    raise VerificationError(
                        f"{tool}/{control_variant} 필수 Host 버전 불일치: {json.dumps(wrong_versions, sort_keys=True)}")
                security_present = any(item["group"] == "org.springframework.security"
                                       for item in graphs[variant])
                if security_present != host:
                    raise VerificationError(f"{tool}/{variant} Host Security 토글과 선택 그래프 불일치")
                comparisons.append({"tool": tool, "variant": variant, "control": control_variant,
                                    "result": result, "selectedHostVersions": expected_host_versions,
                                    "hostSecurityPresent": security_present})
        evidence = {"runId": self.run_id, "sdkVersion": SDK_VERSION,
                    "reports": selected_evidence, "comparisons": comparisons}
        (report_dir / "dependency-comparison.json").write_text(
            json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"DEPENDENCY_COMPARISON_PASS variants={','.join(VARIANTS)} tools=maven,gradle "
              f"evidence={report_dir.relative_to(ROOT) / 'dependency-comparison.json'}")

    def build_maven(self, variant: str, starter: bool, security: bool, host: bool) -> None:
        target = self.output / "maven" / variant
        target.mkdir(parents=True, exist_ok=True)
        docker_root = ROOT.as_posix()
        docker_target = target.as_posix().replace(docker_root, "/workspace", 1)
        docker_repository = self.repository.as_posix().replace(docker_root, "/workspace", 1)
        profiles = self.profiles_for(variant)
        args = ["run", "--rm", "--network", self.network,
                "--label", f"mapinboot.test.run={self.run_id}",
                "--label", "mapinboot.test.owner=boot-compatibility-fixture",
                "--mount", f"type=bind,source={docker_root},target=/workspace",
                "--mount", f"type=volume,source={self.maven_cache},target=/root/.m2/repository",
                "--workdir", "/workspace", "--entrypoint", "mvn", IMAGES["maven"],
                "-B", "-ntp", "-U", "-f", "/workspace/verification/boot-compatibility/pom.xml",
                "clean", "package", f"-Dsdk.version={SDK_VERSION}",
                f"-Dsdk.repository=file://{docker_repository}",
                f"-Dbootcompat.outputDir={docker_target}"]
        if profiles:
            args.append("-P" + ",".join(profiles))
        self.docker(f"maven-{variant}", args)
        self.verify_wars("maven", variant, starter or security, security, host,
                         target / "boot-compatibility-consumer.war",
                         target / "boot-compatibility-consumer-exec.war")

    def build_gradle(self, variant: str, starter: bool, security: bool, host: bool) -> None:
        target = self.output / "gradle" / variant
        target.mkdir(parents=True, exist_ok=True)
        gradle_home = self.output / "gradle-home"
        env = os.environ.copy()
        env["GRADLE_USER_HOME"] = str(gradle_home)
        gradle = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
        args = [str(gradle), "--no-daemon", "--console=plain", "-p", str(FIXTURE),
                "clean", "war", "bootWar", "printSdkProvenance",
                f"-PsdkVersion={SDK_VERSION}", f"-PsdkRepository={self.repository.as_uri()}",
                f"-PbootcompatOutputDir=../../build/boot-compatibility/runs/{self.run_id}/gradle/{variant}",
                f"-PsdkStarter={str(starter or security).lower()}",
                f"-PsdkSecurity={str(security).lower()}",
                f"-PhostSecurity={str(host).lower()}"]
        self.command(f"gradle-{variant}", args, cwd=ROOT, env=env)
        self.verify_wars("gradle", variant, starter or security, security, host,
                         target / "libs" / "boot-compatibility-consumer.war",
                         target / "libs" / "boot-compatibility-consumer-exec.war")

    def verify_wars(self, tool: str, variant: str, starter: bool, security: bool,
                    host: bool, external: Path, executable: Path) -> None:
        if not external.is_file() or not executable.is_file():
            raise VerificationError(f"{tool}/{variant}: WAR 산출물이 없음")
        published = json.loads((self.output / "sdk-published-hashes.json").read_text(encoding="utf-8"))
        with zipfile.ZipFile(external) as war:
            entries = set(war.namelist())
            self.verify_war_entries(tool, variant, entries, starter, security, host, executable=False)
            self.verify_class_major(war, tool, variant)
            jsp = "WEB-INF/jsp/marker.jsp"
            if jsp not in entries or "${marker}" not in war.read(jsp).decode("utf-8"):
                raise VerificationError(f"{tool}/{variant}: JSP 리소스가 WAR에 없음")
            self.verify_sdk_hashes(war, entries, tool, variant, published, starter, security)
        with zipfile.ZipFile(executable) as war:
            entries = set(war.namelist())
            self.verify_war_entries(tool, variant, entries, starter, security, host, executable=True)
            self.verify_class_major(war, tool, variant)
            self.verify_sdk_hashes(war, entries, tool, variant, published, starter, security)
        print(f"WAR {tool}/{variant}: external={sha256(external)} executable={sha256(executable)}")

    @staticmethod
    def verify_war_entries(tool: str, variant: str, entries: set[str],
                           starter: bool, security: bool, host: bool, executable: bool) -> None:
        label = f"{tool}/{variant} {'executable' if executable else 'external'}"
        lib = "WEB-INF/lib/"
        provided = "WEB-INF/lib-provided/"
        packaged = [name for name in entries if name.startswith(lib) and name.endswith(".jar")]
        provided_jars = [name for name in entries if name.startswith(provided) and name.endswith(".jar")]
        sdk_jars = [name for name in entries if name.startswith((lib, provided))
                    and name.endswith(".jar") and "/map-in-boot-" in name]
        ids = {name.rsplit("/", 1)[-1].split("-")[3] for name in sdk_jars
               if name.rsplit("/", 1)[-1].startswith("map-in-boot-")}
        expected = set()
        if starter:
            expected.update({"core", "starter"})
        if security:
            expected.add("security")
        actual = set()
        for name in sdk_jars:
            filename = name.rsplit("/", 1)[-1]
            for artifact in ("core", "starter", "security"):
                if filename.startswith(f"map-in-boot-{artifact}-"):
                    actual.add(artifact)
        if actual != expected:
            raise VerificationError(f"{label}: SDK JAR 범위 불일치, actual={actual} expected={expected}")
        tomcat_libs = [name for name in packaged
                       if "tomcat-embed" in name.lower() or "tomcat-annotations-api" in name.lower()
                       or "servlet-api" in name.lower()]
        if tomcat_libs:
            raise VerificationError(f"{label}: WEB-INF/lib의 컨테이너 API: {tomcat_libs}")
        if executable:
            if not any("tomcat-embed" in name.lower() for name in provided_jars):
                raise VerificationError(f"{label}: 실행 WAR의 WEB-INF/lib-provided Tomcat 누락")
        elif provided_jars:
            raise VerificationError(f"{label}: 외부 WAR에 WEB-INF/lib-provided가 포함됨: {provided_jars}")
        has_security = any("spring-security" in name.lower() for name in packaged + provided_jars)
        if has_security != host:
            raise VerificationError(f"{label}: Host Security 독립 토글 불일치, present={has_security}")

    def verify_class_major(self, war: zipfile.ZipFile, tool: str, variant: str) -> None:
        class_names = ["verification/bootcompatibility/HostController.class"]
        if "host-security" in variant:
            class_names.append("verification/bootcompatibility/Java21PrincipalCallSite.class")
        entries = war.namelist()
        for class_name in class_names:
            path = next((name for name in entries if name.endswith("/" + class_name)), None)
            if path is None:
                raise VerificationError(f"{tool}/{variant}: 소비자 Class가 WAR에 없음: {class_name}")
            data = war.read(path)
            major = int.from_bytes(data[6:8], "big")
            if major != 65:
                raise VerificationError(f"{tool}/{variant}: {class_name} class major {major}, 예상 65")

    @staticmethod
    def verify_principal_snapshot(snapshot: dict) -> int:
        if snapshot.get("analysisStatus", {}).get("security-principal-usage") != "READY":
            raise VerificationError("Java21 Principal 수집 Adapter가 READY가 아님")
        evidence_ids = {item.get("id") for item in snapshot.get("evidence", [])}
        expected = {"getPrincipal", "getName", "getAuthorities", "getAuthentication"}
        found = set()
        evidence_count = 0
        for node in snapshot.get("nodes", []):
            attributes = node.get("attributes", {})
            api_name = attributes.get("apiName")
            location = attributes.get("codeLocation", "")
            if (node.get("type") != "SECURITY_DATA" or api_name not in expected
                    or "Java21PrincipalCallSite#matchesCurrentPrincipal" not in location):
                continue
            references = set(node.get("evidenceIds", []))
            if not references or not references.issubset(evidence_ids):
                raise VerificationError(f"Java21 Principal Fact의 Evidence 참조 불일치: {api_name}")
            found.add(api_name)
            evidence_count += len(references)
        missing = expected - found
        if missing:
            raise VerificationError(f"Java21 Principal 호출 Fact 누락: {sorted(missing)}")
        return evidence_count

    @staticmethod
    def verify_sdk_hashes(war: zipfile.ZipFile, entries: set[str], tool: str, variant: str,
                          published: dict, starter: bool, security: bool) -> None:
        consumed = [name for name in entries if name.startswith(("WEB-INF/lib/", "WEB-INF/lib-provided/"))
                    and "/map-in-boot-" in name and name.endswith(".jar")]
        expected_ids = ["map-in-boot-core", "map-in-boot-starter"] if starter else []
        if security:
            expected_ids.append("map-in-boot-security")
        for artifact_id in expected_ids:
            actual = next((name for name in consumed if artifact_id + "-" in name.rsplit("/", 1)[-1]), None)
            if actual is None:
                raise VerificationError(f"{tool}/{variant}: {artifact_id}가 WAR에서 빠짐")
            digest = hashlib.sha256(war.read(actual)).hexdigest()
            expected = published[artifact_id]["sha256"]
            if digest != expected:
                raise VerificationError(f"{tool}/{variant}: {artifact_id} 게시본 SHA-256 불일치")


def main() -> int:
    parser = argparse.ArgumentParser(description="Boot 호환성 소비 앱 검증")
    parser.add_argument("--mode", choices=("baseline", "strict"), default="strict")
    parser.add_argument("--scenario", choices=("preflight", "build", "dependencies", "runtime", "cleanup"), default="preflight")
    parser.add_argument("--tool", choices=("maven", "gradle", "all"), default="all")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--skip-publish", action="store_true")
    parser.add_argument("--variant", action="append", choices=tuple(VARIANTS), default=None)
    args = parser.parse_args()
    if args.mode == "baseline":
        print("MODE_ALIAS baseline은 strict 호환 별칭이며 동일한 필수 검증을 적용", file=sys.stderr)
        args.mode = "strict"
    run_id = args.run_id or f"bootcompat-{uuid.uuid4().hex[:12]}"
    run = None
    try:
        run = Run(run_id)
        if args.scenario == "preflight":
            if run.baseline.is_file():
                baseline = load_docker_inventory(run.baseline)
                if baseline.get("runId") not in (None, run_id):
                    raise VerificationError("기존 Docker 기준선 run ID 불일치")
            else:
                baseline = run.save_docker_inventory("before")
            if any(item.get("labels", {}).get("mapinboot.test.run") == run_id
                   for kind in ("containers", "networks", "volumes") for item in baseline[kind]):
                raise VerificationError("기준선에 이미 동일 run ID Label 리소스가 존재")
            for kind, name in (("network", run.network), ("volume", run.maven_cache)):
                inspected = subprocess.run(["docker", kind, "inspect", name], capture_output=True,
                                           text=True, check=False)
                if inspected.returncode == 0:
                    labels = subprocess.run(["docker", kind, "inspect", "--format",
                                             '{{index .Labels "mapinboot.test.run"}}|{{index .Labels "mapinboot.test.owner"}}',
                                             name], capture_output=True, text=True, check=False)
                    if labels.returncode != 0 or labels.stdout.strip() != f"{run_id}|boot-compatibility-fixture":
                        raise VerificationError(f"실행 이름과 기존 Docker 리소스 충돌: {kind} {name}")
            print(f"run-id={run_id}")
            print(f"output={run.output.relative_to(ROOT)}")
            print(f"baseline={run.baseline.relative_to(ROOT)}")
            print(f"images={json.dumps(IMAGES, sort_keys=True)}")
            return 0
        if args.scenario == "cleanup":
            run.capture_and_remove_docker()
            return 0
        run.ensure_run_resources()
        if args.scenario == "build":
            run.ensure_images(("maven",))
            run.publish_sdk(skip_publish=args.skip_publish)
            variants = args.variant or list(VARIANTS)
            for variant in variants:
                starter, security, host = VARIANTS[variant]
                if args.tool in ("maven", "all"):
                    run.build_maven(variant, starter, security, host)
                if args.tool in ("gradle", "all"):
                    run.build_gradle(variant, starter, security, host)
            print(f"BUILD_MATRIX_PASS mode={args.mode} variants={','.join(variants)} tool={args.tool}")
        elif args.scenario == "dependencies":
            run.ensure_images(("maven",))
            run.publish_sdk(skip_publish=args.skip_publish)
            run.dependency_reports()
        elif args.scenario == "runtime":
            run.ensure_images(("maven", "tomcat"))
            run.runtime_smoke()
            run.external_redeploy_smoke()
            print(f"RUNTIME_SMOKE_PASS mode={args.mode} run-id={run_id}")
        return 0
    except (VerificationError, OSError) as error:
        if run is not None:
            failure_log = run.logs / "verification-failures.log"
            with failure_log.open("a", encoding="utf-8") as output:
                output.write(f"{datetime.now(timezone.utc).isoformat()} mode={args.mode} scenario={args.scenario}\n")
                output.write(str(error) + "\n\n")
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

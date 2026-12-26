"""Integration tests: MCP tools called with test project path (fixtures_dir).

Tests use demo mode by default and stub OSV when exercising live mode.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import BoundedSemaphore, Event
from typing import Never

import pytest

from mcp_dependency_inspector import server
from mcp_dependency_inspector.core import vulnerability_scanner
from mcp_dependency_inspector.models.package import DependencyGraph, Package
from mcp_dependency_inspector.server import (
    analyze_project_dependencies,
    check_policy_compliance,
    generate_sbom,
    scan_licenses_tool,
    scan_vulnerabilities_tool,
    suggest_dependency_replacements,
)

# ---------------------------------------------------------------------------
# analyze_project_dependencies
# ---------------------------------------------------------------------------


def test_integration_analyze_project_dependencies(fixtures_dir: Path) -> None:
    """Call analyze_project_dependencies on fixtures dir; assert response structure."""
    result = analyze_project_dependencies(str(fixtures_dir))
    assert isinstance(result, dict)
    assert "summary" in result
    assert isinstance(result["summary"], str)
    assert "total_packages" in result
    assert isinstance(result["total_packages"], int)
    assert result["total_packages"] >= 0
    assert "direct_count" in result
    assert "transitive_count" in result
    assert "ecosystem_counts" in result
    assert isinstance(result["ecosystem_counts"], dict)
    assert "packages" in result
    assert isinstance(result["packages"], list)
    for p in result["packages"]:
        assert "name" in p
        assert "version" in p
        assert "ecosystem" in p
    assert result["total_packages"] == len(result["packages"])


def test_integration_analyze_project_dependencies_has_npm_or_pypi(fixtures_dir: Path) -> None:
    """Fixtures contain package.json and requirements.txt so at least one ecosystem."""
    result = analyze_project_dependencies(str(fixtures_dir))
    ecosystems = set(result["ecosystem_counts"].keys())
    assert "npm" in ecosystems or "pypi" in ecosystems


def test_integration_exclude_dirs_limit(fixtures_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.settings, "max_exclude_dirs", 2)
    exclude_dirs = ["absent-one", "absent-two"]

    result = analyze_project_dependencies(str(fixtures_dir), exclude_dirs=exclude_dirs)
    assert result["total_packages"] > 0

    with pytest.raises(ValueError, match=r"exclude_dirs length \(3\) exceeds limit \(2\)"):
        analyze_project_dependencies(str(fixtures_dir), exclude_dirs=[*exclude_dirs, "absent-three"])


def test_integration_analyze_project_limit_keeps_aggregate_counts(tmp_path: Path) -> None:
    """Limit only truncates returned records and marks the hidden count."""
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"zeta":"1.0.0","alpha":"2.0.0","middle":"3.0.0"}}',
        encoding="utf-8",
    )
    full = analyze_project_dependencies(str(tmp_path))
    limited = analyze_project_dependencies(str(tmp_path), limit=1)
    boundary = analyze_project_dependencies(str(tmp_path), limit=full["total_packages"])

    assert full["total_packages"] == 3
    assert len(limited["packages"]) == 1
    assert limited["total_packages"] == full["total_packages"]
    assert limited["direct_count"] == full["direct_count"]
    assert limited["ecosystem_counts"] == full["ecosystem_counts"]
    assert limited["truncated_count"] == 2
    assert limited["packages"][0]["name"] == "alpha"
    assert "**Displayed packages:** 1" in limited["summary"]
    assert "2 hidden by limit" in limited["summary"]
    assert "alpha" in limited["summary"]
    assert "middle" not in limited["summary"]
    assert "truncated_count" not in boundary
    assert len(boundary["packages"]) == full["total_packages"]


@pytest.mark.parametrize("invalid_limit", [0, -1, True, 1.0, "1"])
def test_integration_analyze_project_limit_requires_positive_integer(
    fixtures_dir: Path, invalid_limit: object
) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        analyze_project_dependencies(str(fixtures_dir), limit=invalid_limit)  # type: ignore[arg-type]


def test_integration_analyze_project_limit_does_not_change_policy_or_sbom(
    fixtures_dir: Path,
) -> None:
    limited = analyze_project_dependencies(str(fixtures_dir), limit=1)
    assert limited["total_packages"] > 1
    assert check_policy_compliance(str(fixtures_dir))["packages_checked"] == limited["total_packages"]
    assert generate_sbom(str(fixtures_dir))["package_count"] == limited["total_packages"]


def test_limit_empty_project(tmp_path: Path) -> None:
    assert analyze_project_dependencies(str(tmp_path), limit=1) == analyze_project_dependencies(str(tmp_path))


# ---------------------------------------------------------------------------
# scan_vulnerabilities_tool
# ---------------------------------------------------------------------------


def test_integration_scan_vulnerabilities_tool(fixtures_dir: Path) -> None:
    """Call scan_vulnerabilities_tool; assert JSON structure (DEMO_MODE returns stubs)."""
    result = scan_vulnerabilities_tool(str(fixtures_dir))
    assert isinstance(result, dict)
    assert "summary" in result
    assert isinstance(result["summary"], str)
    assert "counts_by_severity" in result
    assert isinstance(result["counts_by_severity"], dict)
    assert "packages_scanned" in result
    assert isinstance(result["packages_scanned"], int)
    assert "vulnerabilities" in result
    assert isinstance(result["vulnerabilities"], list)
    assert "demo_mode" in result
    for v in result["vulnerabilities"]:
        assert "id" in v
        assert "package_name" in v
        assert "package_version" in v
        assert "severity" in v


# ---------------------------------------------------------------------------
# scan_licenses_tool
# ---------------------------------------------------------------------------


def test_integration_scan_licenses_tool_project_path(fixtures_dir: Path) -> None:
    """Call scan_licenses_tool with project_path; assert response format."""
    result = scan_licenses_tool(project_path=str(fixtures_dir))
    assert isinstance(result, dict)
    assert "error" not in result
    assert "summary" in result
    assert isinstance(result["summary"], str)
    assert "total_packages" in result
    assert isinstance(result["total_packages"], int)
    assert "licenses" in result
    assert isinstance(result["licenses"], list)
    for lic in result["licenses"]:
        assert "package" in lic
        assert "version" in lic
        assert "ecosystem" in lic
        assert "license" in lic
        assert "category" in lic
        assert "is_copyleft" in lic
        assert "is_unknown" in lic


def test_integration_scan_licenses_tool_packages_list() -> None:
    """Call scan_licenses_tool with explicit packages list."""
    result = scan_licenses_tool(
        packages=[
            {"name": "lodash", "version": "4.17.21", "ecosystem": "npm"},
            {"name": "requests", "version": "2.27.0"},
        ]
    )
    assert isinstance(result, dict)
    assert "error" not in result
    assert result["total_packages"] == 2
    assert len(result["licenses"]) == 2
    assert result["licenses"][1]["ecosystem"] == "unknown"


@pytest.mark.parametrize(
    ("package", "error_path"),
    [
        (None, "packages[1]"),
        ({}, "packages[1].name"),
        ({"name": " "}, "packages[1].name"),
        ({"name": None}, "packages[1].name"),
        ({"name": "dep", "ecosystem": "typo"}, "packages[1].ecosystem"),
    ],
)
def test_integration_scan_licenses_rejects_invalid_package(
    package: dict[str, str | None] | None, error_path: str
) -> None:
    result = scan_licenses_tool(packages=[{"name": "valid", "ecosystem": "npm"}, package])

    assert result["success"] is False
    assert error_path in result["error"]
    assert "licenses" not in result


def test_integration_scan_licenses_tool_error_when_no_input() -> None:
    """Neither project_path nor packages → error message."""
    result = scan_licenses_tool()
    assert isinstance(result, dict)
    assert "error" in result


# ---------------------------------------------------------------------------
# check_policy_compliance
# ---------------------------------------------------------------------------


def test_integration_check_policy_compliance(fixtures_dir: Path, policy_yaml: Path) -> None:
    """Call check_policy_compliance with project path and policy file."""
    result = check_policy_compliance(str(fixtures_dir), policy=str(policy_yaml))
    assert isinstance(result, dict)
    assert "summary" in result
    assert isinstance(result["summary"], str)
    assert "compliant" in result
    assert isinstance(result["compliant"], bool)
    assert "packages_checked" in result
    assert isinstance(result["packages_checked"], int)
    assert "violations_count" in result
    assert "violations" in result
    assert isinstance(result["violations"], list)
    assert "demo_mode" in result
    for v in result["violations"]:
        assert "type" in v
        assert "package_name" in v
        assert "package_version" in v
        assert "details" in v


@pytest.mark.parametrize("policy", [None, ""])
def test_integration_check_policy_compliance_default_policy(
    fixtures_dir: Path, policy: str | None
) -> None:
    """Missing and blank policy inputs both use the default config."""
    result = check_policy_compliance(str(fixtures_dir), policy=policy)
    assert "compliant" in result
    assert "violations" in result


def test_integration_check_policy_compliance_policy_dict(fixtures_dir: Path) -> None:
    """check_policy_compliance accepts policy as dict."""
    result = check_policy_compliance(
        str(fixtures_dir),
        policy={"denied_licenses": ["GPL-3.0"], "block_critical_cve": True},
    )
    assert "compliant" in result
    assert "violations" in result


def test_integration_osv_failure_leaves_audit_incomplete(
    fixtures_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(_packages: list[Package]) -> Never:
        raise OSError("test OSV failure")

    monkeypatch.setattr(server.settings, "demo_mode", False)
    monkeypatch.setattr(vulnerability_scanner, "_query_osv_batch", unavailable)
    monkeypatch.setattr(server, "_last_report", None)

    scan = scan_vulnerabilities_tool(str(fixtures_dir))
    audit = check_policy_compliance(str(fixtures_dir))
    resource = json.loads(server.resource_report_latest())

    assert scan["vulnerability_scan_status"] == "unavailable"
    assert scan["demo_mode"] is False
    assert scan["vulnerabilities"] == []
    assert scan["packages_scanned"] == 0
    for report in (audit, resource):
        assert report["vulnerability_scan_status"] == "unavailable"
        assert report["compliant"] is False
        assert report["violations"] == []
        assert "INCOMPLETE" in report["summary"].upper()


def test_integration_osv_id_without_severity_leaves_audit_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "requirements.txt").write_text("test-package==1.0.0\n", encoding="utf-8")
    monkeypatch.setattr(server.settings, "demo_mode", False)
    monkeypatch.setattr(server, "_last_report", None)

    def query_batch(packages: list[Package]) -> list[dict]:
        assert [package.name for package in packages] == ["test-package"]
        return [{"vulns": [{"id": "TEST-SYNTHETIC", "modified": "2026-01-01T00:00:00Z"}]}]

    monkeypatch.setattr(vulnerability_scanner, "_query_osv_batch", query_batch)

    scan = scan_vulnerabilities_tool(str(tmp_path))
    audit = check_policy_compliance(
        str(tmp_path), policy={"block_critical_cve": False, "block_high_cve": True}
    )
    resource = json.loads(server.resource_report_latest())

    assert scan["vulnerability_scan_status"] == "ok"
    (vulnerability,) = scan["vulnerabilities"]
    assert vulnerability["id"] == "TEST-SYNTHETIC"
    assert vulnerability["severity"] == "unknown"
    for report in (audit, resource):
        assert report["vulnerability_scan_status"] == "incomplete"
        assert report["compliant"] is False
        assert report["violations"] == []
        assert "INCOMPLETE" in report["summary"]
        assert "unknown severity" in report["summary"].lower()
        assert "No policy violations detected." not in report["summary"]


def test_integration_malformed_manifest_aborts_policy_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "_last_report", None)
    (tmp_path / "requirements.txt").write_text("test-package==1.0.0\n", encoding="utf-8")
    check_policy_compliance(str(tmp_path))
    previous_report = server.resource_report_latest()
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "package.json").write_text("{", encoding="utf-8")

    with pytest.raises(ValueError, match=r"nested/package\.json"):
        check_policy_compliance(str(tmp_path))

    assert server.resource_report_latest() == previous_report


@pytest.mark.parametrize(
    ("argument", "filename", "message"),
    [
        ("policy_path", "link.json", "not under allowed base directory"),
        ("policy", "missing.json", "Cannot resolve policy file"),
        ("policy_path", "broken.json", "Cannot load policy file"),
    ],
)
def test_integration_check_rejects_bad_policy_before_scanning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argument: str, filename: str, message: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    outside_policy = tmp_path / "outside.json"
    outside_policy.write_text("{}", encoding="utf-8")
    (project / "link.json").symlink_to(outside_policy)
    (project / "broken.json").write_text("{", encoding="utf-8")
    monkeypatch.setattr(server.settings, "allowed_base_path", str(project))

    def unexpected_scan(*args: object, **kwargs: object) -> None:
        pytest.fail("Project scan started before the policy was validated")

    monkeypatch.setattr(server, "scan_project", unexpected_scan)

    with pytest.raises(ValueError, match=message):
        check_policy_compliance(str(project), **{argument: str(project / filename)})


@pytest.mark.parametrize(
    ("tool_name", "resource_name"),
    [
        ("check_policy_compliance", "resource_report_latest"),
        ("generate_sbom", "resource_sbom_latest_spdx"),
    ],
)
def test_timeout_returns_while_worker_is_busy_and_preserves_latest(
    fixtures_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    resource_name: str,
) -> None:
    call = getattr(server, tool_name)
    latest = getattr(server, resource_name)
    slow_project = tmp_path / "slow"
    slow_project.mkdir()
    started, release, finished = Event(), Event(), Event()
    scan = server.scan_project

    def controlled_scan(
        project_path: str, exclude_dirs: list[str] | None
    ) -> tuple[DependencyGraph, dict[str, str]]:
        if Path(project_path) == slow_project.resolve():
            started.set()
            release.wait(timeout=5)
            finished.set()
        return scan(project_path, exclude_dirs)

    monkeypatch.setattr(server, "scan_project", controlled_scan)
    monkeypatch.setattr(server, "_last_report", None)
    monkeypatch.setattr(server, "_last_sboms", {})
    with ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(server, "_tool_executor", executor)
        monkeypatch.setattr(server, "_tool_slots", BoundedSemaphore(1))
        call(str(fixtures_dir))
        previous = latest()
        monkeypatch.setattr(server.settings, "tool_timeout_seconds", 0.2)
        try:
            with pytest.raises(ValueError, match="timed out"):
                call(str(slow_project))
            assert started.is_set() and not finished.is_set()
            with pytest.raises(ValueError, match="workers are busy"):
                call(str(fixtures_dir))
        finally:
            release.set()
        executor.submit(lambda: None).result(timeout=5)
        assert latest() == previous
        monkeypatch.setattr(server.settings, "tool_timeout_seconds", 5)
        call(str(fixtures_dir))


# ---------------------------------------------------------------------------
# generate_sbom
# ---------------------------------------------------------------------------


def test_integration_generate_sbom_spdx(fixtures_dir: Path) -> None:
    """Generate SPDX SBOM; assert structure."""
    result = generate_sbom(str(fixtures_dir), format="spdx")
    assert isinstance(result, dict)
    assert "error" not in result
    assert result["format"] == "spdx"
    assert "package_count" in result
    assert "sbom" in result
    sbom = result["sbom"]
    assert isinstance(sbom, dict)
    assert sbom.get("spdxVersion") == "SPDX-2.3"
    assert "packages" in sbom
    assert isinstance(sbom["packages"], list)
    assert len(sbom["packages"]) == result["package_count"]


def test_integration_generate_sbom_cyclonedx(fixtures_dir: Path) -> None:
    """Generate CycloneDX SBOM; assert structure."""
    result = generate_sbom(str(fixtures_dir), format="cyclonedx")
    assert isinstance(result, dict)
    assert "error" not in result
    assert result["format"] == "cyclonedx"
    assert "package_count" in result
    assert "sbom" in result
    sbom = result["sbom"]
    assert isinstance(sbom, dict)
    assert sbom.get("bomFormat") == "CycloneDX"
    assert "components" in sbom
    assert isinstance(sbom["components"], list)
    assert len(sbom["components"]) == result["package_count"]


def test_integration_generate_sbom_invalid_format(fixtures_dir: Path) -> None:
    """Unknown format returns error dict."""
    result = generate_sbom(str(fixtures_dir), format="invalid")
    assert "error" in result


# ---------------------------------------------------------------------------
# suggest_dependency_replacements
# ---------------------------------------------------------------------------


def test_integration_suggest_dependency_replacements() -> None:
    """Call suggest_dependency_replacements; assert structure (stub in DEMO_MODE)."""
    result = suggest_dependency_replacements(
        [
            {"name": "lodash", "version": "4.17.15", "reason": "cve"},
            {"name": "requests", "version": "2.27.0", "reason": "license"},
        ]
    )
    assert isinstance(result, dict)
    assert "results" in result
    assert isinstance(result["results"], list)
    assert len(result["results"]) == 2
    for r in result["results"]:
        assert "package" in r
        assert "version" in r
        assert "reason" in r
        assert "alternatives" in r
        assert isinstance(r["alternatives"], list)


def test_integration_suggest_dependency_replacements_wrapped_list() -> None:
    """Accept packages sent as [[{...}, {...}]] (e.g. by MCP Inspector)."""
    result = suggest_dependency_replacements(
        [
            [
                {"name": "lodash", "version": "4.17.15", "ecosystem": "npm", "reason": "cve"},
                {"name": "requests", "version": "2.27.0", "ecosystem": "pypi", "reason": "cve"},
            ]
        ]
    )
    assert isinstance(result, dict)
    assert "results" in result
    assert len(result["results"]) == 2
    for r in result["results"]:
        for alt in r["alternatives"]:
            assert "name" in alt
            assert "version" in alt
            assert "license" in alt
            assert "reason" in alt
    assert result.get("demo_mode") is True


# ---------------------------------------------------------------------------
# Error handling: invalid path
# ---------------------------------------------------------------------------


def test_integration_analyze_project_nonexistent_path() -> None:
    """Non-existent project path raises ValueError."""
    with pytest.raises(ValueError, match="Path does not exist|not a directory"):
        analyze_project_dependencies("/nonexistent/path/xyz")


def test_integration_generate_sbom_nonexistent_path() -> None:
    """generate_sbom with non-existent path raises ValueError."""
    with pytest.raises(ValueError, match="Path does not exist|not a directory"):
        generate_sbom("/nonexistent/path/xyz", format="spdx")


def test_violation_identity_survives_same_name_and_version(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text('{"dependencies":{"shared":"1.0"}}')
    (tmp_path / "requirements.txt").write_text("shared==1.0\n")
    monkeypatch.setattr(server.settings, "demo_mode", False)

    def query(packages):
        return [
            {"vulns": [{"id": "OSV-1", "database_specific": {"severity": "HIGH"}}]}
            if p.ecosystem.value == "npm" else {}
            for p in packages
        ]

    monkeypatch.setattr(vulnerability_scanner, "_query_osv_batch", query)
    report = check_policy_compliance(
        str(tmp_path), policy={"deny_unknown_license": True, "block_high_cve": True}
    )
    assert len(report["violations"]) == 3
    assert {(v["ecosystem"], v["type"], v.get("vulnerability_id")) for v in report["violations"]} == {
        ("npm", "unknown_license", None),
        ("pypi", "unknown_license", None),
        ("npm", "cve", "OSV-1"),
    }
    assert json.loads(server.resource_report_latest())["violations"] == report["violations"]


def test_policy_profile_mixed_manifests_and_license_collision(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text(
        '{"name":"shared","license":"MIT","dependencies":{"shared":"1.0"}}'
    )
    (tmp_path / "requirements.txt").write_text("shared==1.0\n")
    policy = Path(__file__).resolve().parents[1] / "demo_project/policy_mixed.yaml"
    monkeypatch.setattr(server.settings, "demo_mode", False)
    monkeypatch.setattr(vulnerability_scanner, "_query_osv_batch", lambda packages: [{}, {}])
    result = check_policy_compliance(str(tmp_path), policy_path=str(policy))
    assert result["packages_checked"] == 2
    assert [(v["ecosystem"], v["type"]) for v in result["violations"]] == [
        ("pypi", "unknown_license")
    ]
    assert result["compliant"] is False
    denied = check_policy_compliance(str(tmp_path), policy={"denied_licenses": ["MIT"]})
    assert [(v["ecosystem"], v["type"]) for v in denied["violations"]] == [("npm", "license")]

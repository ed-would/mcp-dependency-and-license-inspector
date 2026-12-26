"""Exercise the CLI against local manifests without calling OSV."""

import json
import sys

import pytest

from mcp_dependency_inspector import entrypoint, server
from mcp_dependency_inspector.core import vulnerability_scanner


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(server.settings, "demo_mode", False)
    monkeypatch.setattr(server.settings, "allowed_base_path", str(tmp_path))
    monkeypatch.setattr(vulnerability_scanner, "_query_osv_batch", lambda packages: [{}])
    (tmp_path / "requirements.txt").write_text("sample==1.2.3\n")
    return tmp_path


@pytest.mark.parametrize("strict, code", [(False, 0), (True, 1)])
def test_ci_returns_mcp_report(project, monkeypatch, capsys, strict, code):
    args = [str(project)]
    if strict:
        policy = project / "policy.yaml"
        policy.write_text("deny_unknown_license: true\n")
        args.append(str(policy))
    monkeypatch.setattr(sys, "argv", ["inspector", "ci-check", *args])
    with pytest.raises(SystemExit) as result:
        entrypoint.main()
    assert result.value.code == code
    report = json.loads(capsys.readouterr().out)
    assert report == server.check_policy_compliance(*args)
    assert report["packages_checked"] == 1


@pytest.mark.parametrize("status", ["unavailable", "incomplete"])
def test_ci_incomplete_takes_priority_over_violations(project, monkeypatch, capsys, status):
    def scan(packages):
        if status == "unavailable":
            raise OSError("offline")
        return [{"vulns": [{"id": "OSV-TEST"}]}]

    monkeypatch.setattr(vulnerability_scanner, "_query_osv_batch", scan)
    policy = project / "strict.json"
    policy.write_text('{"deny_unknown_license":true}')
    assert entrypoint.run_ci_check([str(project), str(policy)]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["vulnerability_scan_status"] == status
    assert report["violations_count"] == 1
    assert report["compliant"] is False


def test_ci_no_success_artifact_on_invalid_input(project, monkeypatch, capsys):
    for args in ([], [""], [str(project), ""], [str(project.parent)],
                 [str(project), str(project / "missing.yaml")]):
        assert entrypoint.run_ci_check(args) == 2
    empty = project / "empty"
    empty.mkdir()
    assert entrypoint.run_ci_check([str(empty)]) == 2
    monkeypatch.setattr(server.settings, "demo_mode", True)
    assert entrypoint.run_ci_check([str(project)]) == 2
    assert not capsys.readouterr().out

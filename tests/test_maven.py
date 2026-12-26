"""Standalone POMs must have a determinate set of direct dependencies."""

import json

import pytest

from mcp_dependency_inspector import server
from mcp_dependency_inspector.parsers.maven import parse_pom_xml

PROJECT = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId><artifactId>app</artifactId><version>1</version>
  <licenses><license><name>MIT</name></license></licenses>
  {body}
</project>"""
DEP = """<dependency>
<groupId>org.example</groupId><artifactId>lib</artifactId>{fields}
</dependency>"""


def write_pom(directory, body):
    path = directory / "pom.xml"
    path.write_text(PROJECT.format(body=body))
    return str(path)


def test_maven_local_management_and_properties(tmp_path):
    managed = DEP.format(fields="<version>${lib.version}</version>")
    unused = managed.replace(">lib<", ">unused<")
    direct = DEP.format(fields="<scope>runtime</scope>")
    body = f"""
        <properties><lib.version>2.5.1</lib.version></properties>
        <dependencyManagement><dependencies>{managed}{unused}</dependencies></dependencyManagement>
        <dependencies>{direct}{direct}</dependencies>
    """
    packages = parse_pom_xml(write_pom(tmp_path, body))
    assert [(p.name, p.version, p.direct) for p in packages] == [
        ("org.example:lib", "2.5.1", True)
    ]
    assert parse_pom_xml(write_pom(tmp_path, "")) == []


@pytest.mark.parametrize(
    "body",
    [
        "<parent/>",
        "<modules/>",
        "<profiles/>",
        "<dependencyManagement><dependencies>"
        + DEP.format(fields="<scope>import</scope><type>pom</type><version>1</version>")
        + "</dependencies></dependencyManagement>",
        "<dependencies>"
        + DEP.format(fields="<version>1</version>")
        + DEP.format(fields="<version>2</version>")
        + "</dependencies>",
        *[
            "<dependencies>" + DEP.format(fields=f) + "</dependencies>"
            for f in [
                "",
                "<version>${missing}</version>",
                "<version>[1,2)</version>",
                "<version>1</version><classifier>tests</classifier>",
            ]
        ],
    ],
)
def test_unsupported_pom_prevents_passing_mixed_audit(tmp_path, body):
    (tmp_path / "requirements.txt").write_text("sample==1\n")
    write_pom(tmp_path, body)
    with pytest.raises(ValueError, match="Unsupported manifest.*pom.xml"):
        server.check_policy_compliance(str(tmp_path))


def test_xml_limits(tmp_path, monkeypatch):
    path = tmp_path / "pom.xml"
    path.write_text("<project>")
    with pytest.raises(ValueError, match="Failed to parse manifest"):
        server.analyze_project_dependencies(str(tmp_path))
    path.write_text("<!DOCTYPE project>" + PROJECT.format(body=""))
    with pytest.raises(ValueError, match="DTD"):
        server.analyze_project_dependencies(str(tmp_path))
    monkeypatch.setattr(server.settings, "max_manifest_file_bytes", 10)
    with pytest.raises(ValueError, match="exceeds"):
        server.analyze_project_dependencies(str(tmp_path))


def test_direct_maven_from_manifest_to_policy_and_sbom(
    tmp_path, monkeypatch, httpx_mock
):
    dep = DEP.format(fields="<version>1.2.3</version><scope>test</scope>")
    write_pom(tmp_path, f"<dependencies>{dep}</dependencies>")
    path = str(tmp_path)
    monkeypatch.setattr(server.settings, "demo_mode", False)
    monkeypatch.setattr(server.settings, "osv_api_base", "https://osv.test")
    for _ in range(2):
        httpx_mock.add_response(
            url="https://osv.test/v1/querybatch",
            method="POST",
            json={
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "OSV-MAVEN-1",
                                "database_specific": {"severity": "CRITICAL"},
                            }
                        ]
                    }
                ]
            },
        )
    result = server.analyze_project_dependencies(path)
    assert result["ecosystem_counts"] == {"maven": 1}
    assert result["packages"][0]["name"] == "org.example:lib"
    assert server.scan_licenses_tool(path)["licenses"][0]["is_unknown"]
    assert (
        server.scan_vulnerabilities_tool(path)["vulnerabilities"][0]["id"]
        == "OSV-MAVEN-1"
    )
    policy = server.check_policy_compliance(path, policy={"deny_unknown_license": True})
    assert not policy["compliant"]
    assert {v["type"] for v in policy["violations"]} == {"unknown_license", "cve"}
    for req in httpx_mock.get_requests():
        assert json.loads(req.content) == {
            "queries": [
                {
                    "package": {"name": "org.example:lib", "ecosystem": "Maven"},
                    "version": "1.2.3",
                }
            ]
        }
    spdx = server.generate_sbom(path, "spdx")["sbom"]
    cdx = server.generate_sbom(path, "cyclonedx")["sbom"]
    purl = "pkg:maven/org.example/lib@1.2.3"
    assert spdx["packages"][0]["externalRefs"][0]["referenceLocator"] == purl
    assert cdx["components"][0]["purl"] == purl

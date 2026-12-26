"""Read direct JAR declarations from a standalone Maven POM, without building it."""

import re
from xml.etree import ElementTree as ET

from ..models.package import Ecosystem, Package

_NAMESPACE = "{http://maven.apache.org/POM/4.0.0}"
_LITERAL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


class UnsupportedPom(ValueError):
    """Only fixed diagnostics, never values from the file."""


class _PomTree(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise UnsupportedPom("DTD declarations are not supported")


def _child(parent: ET.Element, tag: str) -> ET.Element | None:
    found = parent.findall(tag)
    if len(found) > 1:
        raise UnsupportedPom("Duplicate POM element")
    return found[0] if found else None


def _text(parent: ET.Element, tag: str, default: str = "") -> str:
    node = _child(parent, tag)
    if node is None:
        return default
    if len(node) or not (node.text or "").strip():
        raise UnsupportedPom("Expected a non-empty scalar POM field")
    return (node.text or "").strip()


def parse_pom_xml(path: str) -> list[Package]:
    """Resolve explicit versions, simple local properties and local management."""
    try:
        parser = ET.XMLParser(target=_PomTree())
        root = ET.parse(path, parser=parser).getroot()
    except (ET.ParseError, LookupError) as exc:
        raise ValueError("Invalid XML") from exc

    prefix = _NAMESPACE if root.tag == _NAMESPACE + "project" else ""
    for node in root.iter():
        if not node.tag.startswith(prefix) or "{" in node.tag.removeprefix(prefix):
            raise UnsupportedPom("Unsupported XML namespace")
        node.tag = node.tag.removeprefix(prefix)
    if root.tag != "project" or _text(root, "modelVersion") != "4.0.0":
        raise UnsupportedPom("Expected Maven project model 4.0.0")
    if any(root.find(tag) is not None for tag in ("parent", "profiles", "modules")):
        raise UnsupportedPom(
            "Parent POMs, profiles and multi-module builds require Maven"
        )

    props = _child(root, "properties")
    properties = {}
    if props is not None:
        for prop in props:
            if prop.tag in properties:
                raise UnsupportedPom("Duplicate POM property")
            if not len(prop):
                properties[prop.tag] = (prop.text or "").strip()

    def declarations(parent: ET.Element, defaults: dict[str, str]) -> dict[str, str]:
        versions: dict[str, str] = {}
        deps = _child(parent, "dependencies")
        if deps is None:
            return versions
        for dep in deps:
            if dep.tag != "dependency" or _child(dep, "classifier") is not None:
                raise UnsupportedPom("Only unclassified JAR dependencies are supported")
            if _text(dep, "type", "jar") != "jar" or _text(
                dep, "scope", "compile"
            ) not in {"compile", "provided", "runtime", "test"}:
                raise UnsupportedPom(
                    "Unsupported dependency type or scope, including BOM imports"
                )
            group = _text(dep, "groupId")
            artifact = _text(dep, "artifactId")
            if not _LITERAL.fullmatch(group) or not _LITERAL.fullmatch(artifact):
                raise UnsupportedPom("Expected literal Maven group and artifact IDs")
            name = f"{group}:{artifact}"
            version = _text(dep, "version", defaults.get(name, ""))
            ref = re.fullmatch(r"\$\{([\w.-]+)\}", version)
            if ref:
                version = properties.get(ref[1], "")
            if not _LITERAL.fullmatch(version) or version.upper() in {
                "LATEST",
                "RELEASE",
            }:
                raise UnsupportedPom(
                    "Missing, dynamic or unresolved dependency version"
                )
            if name in versions and versions[name] != version:
                raise UnsupportedPom("Conflicting versions for a Maven dependency")
            versions[name] = version
        return versions

    management = _child(root, "dependencyManagement")
    managed = declarations(management, {}) if management is not None else {}
    return [
        Package(name=name, version=version, ecosystem=Ecosystem.MAVEN, direct=True)
        for name, version in declarations(root, managed).items()
    ]

"""Walk a project directory and collect all dependency information from manifests."""

import logging
import os
from collections import Counter
from pathlib import Path
from stat import S_ISREG
from typing import Callable

from ruamel.yaml.error import YAMLError

from ..config import settings
from ..models.package import DependencyGraph, Ecosystem, Package
from ..parsers.maven import UnsupportedPom, parse_pom_xml
from ..parsers.npm import parse_package_json, parse_package_lock_json, parse_pnpm_lock
from ..parsers.pip import parse_poetry_lock, parse_pyproject_toml, parse_requirements_txt

logger = logging.getLogger(__name__)

# Manifest filename → parser, ecosystem, returns license metadata.
_MANIFEST_PARSERS: dict[
    str,
    tuple[Callable[..., tuple[list[Package], dict[str, str]] | list[Package]], Ecosystem, bool],
] = {
    "pom.xml": (parse_pom_xml, Ecosystem.MAVEN, False),
    "package.json": (parse_package_json, Ecosystem.NPM, True),
    "package-lock.json": (parse_package_lock_json, Ecosystem.NPM, False),
    "pnpm-lock.yaml": (parse_pnpm_lock, Ecosystem.NPM, False),
    "requirements.txt": (parse_requirements_txt, Ecosystem.PYPI, False),
    "pyproject.toml": (parse_pyproject_toml, Ecosystem.PYPI, True),
    "poetry.lock": (parse_poetry_lock, Ecosystem.PYPI, False),
}


def scan_project(
    project_path: str,
    exclude_dirs: list[str] | None = None,
) -> tuple[DependencyGraph, dict[str, dict[str, str]]]:
    """Walk project_path, discover manifest files, and parse them.

    Returns:
        (DependencyGraph, license_metadata) where license_metadata is a combined
        {package_name: {ecosystem: license_str}} dict from all manifests that provide it.

    Skips excluded directories (default: settings.exclude_dirs).
    Deduplicates packages by (name, version, ecosystem).
    """
    excluded: set[str] = set(exclude_dirs if exclude_dirs is not None else settings.exclude_dirs)
    allowed_base = (
        Path(settings.allowed_base_path).expanduser().resolve()
        if settings.allowed_base_path
        else None
    )

    all_packages: dict[tuple[str, str, str], Package] = {}
    license_sources: dict[str, dict[str, str]] = {}

    if not os.path.isdir(project_path):
        logger.warning("Project path does not exist or is not a directory: %s", project_path)
        return _build_graph([]), {}

    for dirpath, dirnames, filenames in os.walk(project_path, topdown=True):
        # Prune excluded directories in-place so os.walk won't descend into them
        dirnames[:] = [d for d in dirnames if d not in excluded]

        for filename in filenames:
            if filename not in _MANIFEST_PARSERS:
                continue

            file_path = os.path.join(dirpath, filename)
            parser, ecosystem, has_license_map = _MANIFEST_PARSERS[filename]

            relative_path = os.path.relpath(file_path, project_path)
            logger.debug("Parsing manifest: %r", relative_path)
            try:
                resolved_path = Path(file_path).resolve(strict=True)
            except (OSError, RuntimeError):
                logger.warning("Could not resolve manifest %r", relative_path)
                raise ValueError(f"Failed to access manifest {relative_path!r}") from None

            if allowed_base is not None and not resolved_path.is_relative_to(allowed_base):
                raise ValueError(
                    f"Manifest file {relative_path!r} resolves outside the configured allowed base path"
                )

            try:
                file_stat = resolved_path.stat()
            except OSError:
                logger.warning("Could not read manifest size for %r", relative_path)
                raise ValueError(f"Failed to access manifest {relative_path!r}") from None
            if not S_ISREG(file_stat.st_mode):
                raise ValueError(f"Manifest file {relative_path!r} is not a regular file")
            file_size = file_stat.st_size
            if file_size > settings.max_manifest_file_bytes:
                raise ValueError(
                    f"Manifest file {relative_path!r} exceeds "
                    f"MAX_MANIFEST_FILE_BYTES ({file_size} > "
                    f"{settings.max_manifest_file_bytes} bytes)"
                )

            try:
                if has_license_map:
                    result = parser(str(resolved_path))
                    if isinstance(result, tuple):
                        pkgs, lic_map = result
                    else:
                        pkgs = result
                        lic_map = {}
                    for name, license_name in lic_map.items():
                        license_sources.setdefault(name, {})[ecosystem.value] = license_name
                else:
                    raw = parser(str(resolved_path))
                    pkgs = raw if isinstance(raw, list) else []
            except UnsupportedPom as exc:
                raise ValueError(f"Unsupported manifest {relative_path!r}: {exc}") from None
            except (OSError, ValueError, TypeError, YAMLError, RecursionError):
                # Parser diagnostics can include file contents and resolved paths.
                logger.warning("Failed to parse manifest %r", relative_path)
                raise ValueError(f"Failed to parse manifest {relative_path!r}") from None

            for pkg in pkgs:
                dedup_key = (pkg.name, pkg.version, pkg.ecosystem.value)
                if dedup_key not in all_packages:
                    all_packages[dedup_key] = pkg

    package_list = list(all_packages.values())
    graph = _build_graph(package_list)
    return graph, license_sources


def _build_graph(packages: list[Package]) -> DependencyGraph:
    """Construct a DependencyGraph from a flat package list."""
    ecosystem_counts: Counter[str] = Counter()
    direct_count = 0
    transitive_count = 0

    for pkg in packages:
        ecosystem_counts[pkg.ecosystem.value] += 1
        if pkg.direct:
            direct_count += 1
        else:
            transitive_count += 1

    return DependencyGraph(
        packages=packages,
        ecosystem_counts=dict(ecosystem_counts),
        direct_count=direct_count,
        transitive_count=transitive_count,
    )

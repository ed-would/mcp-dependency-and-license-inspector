"""Policy compliance evaluation."""

import json
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..models.license_model import LicenseCategory, PackageLicense
from ..models.package import DependencyGraph
from ..models.policy import ComplianceReport, ComplianceScanStatus, PolicyConfig, PolicyViolation
from ..models.vulnerability import Severity, VulnerabilityReport


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate policy key")
    return data


def load_policy(policy_input: dict | str) -> PolicyConfig:
    """Load PolicyConfig from a dict or a YAML/JSON file path."""
    if isinstance(policy_input, dict):
        return PolicyConfig(**policy_input)

    path = Path(policy_input)
    suffix = path.suffix.lower()
    try:
        raw = path.read_text(encoding="utf-8")
        if suffix == ".json":
            data = json.loads(raw, object_pairs_hook=_unique_keys)
        elif suffix in (".yaml", ".yml"):
            data = YAML(typ="safe").load(raw)
        else:
            try:
                data = json.loads(raw, object_pairs_hook=_unique_keys)
            except json.JSONDecodeError:
                data = YAML(typ="safe").load(raw)
        return PolicyConfig.model_validate(data)
    except OSError as exc:
        raise ValueError(f"Cannot load policy file {path}: {exc.strerror}") from exc
    except (ValueError, YAMLError):
        raise ValueError(
            f"Cannot load policy file {path}: expected valid YAML or JSON policy settings"
        ) from None


def evaluate_compliance(
    dep_graph: DependencyGraph,
    package_licenses: list[PackageLicense],
    vuln_report: VulnerabilityReport | None,
    policy: PolicyConfig,
) -> ComplianceReport:
    """Evaluate policy compliance for the dependency graph.

    Checks:
    - Denied licenses
    - Unknown licenses when deny_unknown_license=True
    - Critical CVEs when block_critical_cve=True
    - High CVEs when block_high_cve=True
    """
    violations: list[PolicyViolation] = []
    packages_checked = len(dep_graph.packages)

    bound = policy.bound_rules()
    license_lists = {
        eco: ({lic.upper() for lic in rules.denied_licenses},
              {lic.upper() for lic in rules.allowed_licenses})
        for eco, rules in {"": policy, **bound}.items()
    }
    for pkg_license in package_licenses:
        pkg = pkg_license.package
        lic = pkg_license.license
        eco = pkg.ecosystem.value
        rules = bound.get(eco, policy)
        denied_upper, allowed_upper = license_lists.get(eco, license_lists[""])

        # Check denied licenses
        if lic.spdx_id and lic.spdx_id.upper() in denied_upper:
            violations.append(
                PolicyViolation(
                    type="license",
                    ecosystem=pkg.ecosystem.value,
                    package_name=pkg.name,
                    package_version=pkg.version,
                    details=f"License {lic.spdx_id!r} is explicitly denied by policy",
                    recommendation=f"Replace {pkg.name} with a package using a permitted license",
                )
            )
            continue

        # Check for name-based denied match when SPDX id unavailable
        if not lic.spdx_id and lic.name.upper() in denied_upper:
            violations.append(
                PolicyViolation(
                    type="license",
                    ecosystem=pkg.ecosystem.value,
                    package_name=pkg.name,
                    package_version=pkg.version,
                    details=f"License {lic.name!r} is explicitly denied by policy",
                    recommendation=f"Replace {pkg.name} with a package using a permitted license",
                )
            )
            continue

        # Unknown license check
        if rules.deny_unknown_license and lic.category == LicenseCategory.UNKNOWN:
            violations.append(
                PolicyViolation(
                    type="unknown_license",
                    ecosystem=pkg.ecosystem.value,
                    package_name=pkg.name,
                    package_version=pkg.version,
                    details=f"License is unknown or could not be classified for {pkg.name}=={pkg.version}",
                    recommendation="Verify the license manually or choose a package with a known SPDX license",
                )
            )

        # Allowed-list enforcement: if allowed_licenses is set, any license NOT in it is a violation
        if allowed_upper and lic.category != LicenseCategory.UNKNOWN:
            spdx_key = lic.spdx_id.upper() if lic.spdx_id else ""
            name_upper = lic.name.upper()
            in_allowed = (spdx_key in allowed_upper) or (name_upper in allowed_upper)
            if not in_allowed:
                violations.append(
                    PolicyViolation(
                        type="license",
                        ecosystem=pkg.ecosystem.value,
                        package_name=pkg.name,
                        package_version=pkg.version,
                        details=(
                            f"License {lic.spdx_id or lic.name!r} is not in the allowed licenses list"
                        ),
                        recommendation=f"Replace {pkg.name} with a package using an allowed license",
                    )
                )

    vulnerability_scan_status: ComplianceScanStatus | None = (
        vuln_report.status if vuln_report else None
    )
    if vuln_report:
        for vuln in vuln_report.vulnerabilities:
            rules = bound.get(vuln.ecosystem, policy)
            if (vuln.severity == Severity.UNKNOWN
                    and (rules.block_critical_cve or rules.block_high_cve)
                    and vulnerability_scan_status != "unavailable"):
                vulnerability_scan_status = "incomplete"
            if vuln.severity == Severity.CRITICAL and rules.block_critical_cve:
                label = "Critical"
            elif vuln.severity == Severity.HIGH and rules.block_high_cve:
                label = "High severity"
            else:
                continue
            violations.append(
                PolicyViolation(
                    type="cve",
                    ecosystem=vuln.ecosystem,
                    vulnerability_id=vuln.id,
                    package_name=vuln.package_name,
                    package_version=vuln.package_version,
                    details=f"{label} vulnerability {vuln.id}: {vuln.title or vuln.description}",
                    recommendation=(
                        f"Upgrade {vuln.package_name} to {vuln.fixed_version}"
                        if vuln.fixed_version
                        else f"Remove or replace {vuln.package_name}"
                    ),
                )
            )

    return ComplianceReport(
        compliant=len(violations) == 0
        and vulnerability_scan_status not in {"unavailable", "incomplete"},
        violations=violations,
        packages_checked=packages_checked,
        vulnerability_scan_status=vulnerability_scan_status,
    )

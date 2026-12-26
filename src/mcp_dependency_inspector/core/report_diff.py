"""Compare complete policy reports without rescanning either project."""

from collections import Counter

from pydantic import BaseModel, Field

from ..models.policy import PolicyViolation


class _Report(BaseModel):
    compliant: bool
    packages_checked: int = Field(gt=0)
    violations_count: int
    violations: list[PolicyViolation]
    demo_mode: bool
    vulnerability_scan_status: str


def _index(data: dict) -> Counter[tuple[str, ...]]:
    report = _Report.model_validate(data, strict=True)
    if report.demo_mode or report.vulnerability_scan_status != "ok":
        raise ValueError("Expected a completed, non-demo audit")
    if report.violations_count != len(report.violations) or report.compliant != (
        not report.violations
    ):
        raise ValueError("Inconsistent compliance status or violation count")

    keys: Counter[tuple[str, ...]] = Counter()
    for item in report.violations:
        if (
            item.ecosystem not in {"npm", "pypi", "maven"}
            or not item.package_name.strip()
            or not item.package_version.strip()
            or not item.details.strip()
            or item.type not in {"license", "unknown_license", "cve"}
        ):
            raise ValueError(
                "Missing or invalid finding identity. Regenerate both reports."
            )
        if item.type == "cve" and not (item.vulnerability_id or "").strip():
            raise ValueError("Missing vulnerability_id. Regenerate both reports.")
        keys[
            (
                item.ecosystem,
                item.package_name,
                item.package_version,
                item.type,
                (item.vulnerability_id or "") if item.type == "cve" else "",
            )
        ] += 1
    return keys


def compare_reports(before: dict, after: dict) -> dict:
    old, new = _index(before), _index(after)

    def rows(counts):
        return [
            {
                "ecosystem": eco,
                "package_name": name,
                "package_version": version,
                "type": kind,
                **({"vulnerability_id": osv_id} if osv_id else {}),
                "count": count,
            }
            for (eco, name, version, kind, osv_id), count in sorted(counts.items())
        ]

    return {
        "added": rows(new - old),
        "removed": rows(old - new),
        "unchanged": (old & new).total(),
    }

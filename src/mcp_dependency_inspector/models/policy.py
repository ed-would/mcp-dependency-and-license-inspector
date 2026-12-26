from typing import Literal

from pydantic import BaseModel


ComplianceScanStatus = Literal["ok", "demo", "unavailable", "incomplete"]


class PolicyConfig(BaseModel):
    allowed_licenses: list[str] = []
    denied_licenses: list[str] = []
    deny_unknown_license: bool = False
    block_critical_cve: bool = True
    block_high_cve: bool = False


class PolicyViolation(BaseModel):
    type: str  # "license" | "cve" | "unknown_license"
    package_name: str
    package_version: str
    details: str
    recommendation: str = ""
    ecosystem: str = "unknown"
    vulnerability_id: str | None = None


class ComplianceReport(BaseModel):
    compliant: bool
    violations: list[PolicyViolation]
    packages_checked: int
    vulnerability_scan_status: ComplianceScanStatus | None = None

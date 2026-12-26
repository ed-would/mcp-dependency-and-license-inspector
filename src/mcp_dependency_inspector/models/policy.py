from typing import Literal

from pydantic import BaseModel, model_validator


ComplianceScanStatus = Literal["ok", "demo", "unavailable", "incomplete"]


class PolicyRules(BaseModel, extra="forbid"):
    allowed_licenses: list[str] = []
    denied_licenses: list[str] = []
    deny_unknown_license: bool = False
    block_critical_cve: bool = True
    block_high_cve: bool = False


class PolicyConfig(PolicyRules):
    profiles: dict[str, PolicyRules] = {}
    ecosystem_binding: dict[Literal["npm", "pypi", "maven"], str] = {}

    @model_validator(mode="after")
    def validate_bindings(self):
        if set(self.ecosystem_binding.values()) != set(self.profiles):
            raise ValueError("Each profile must be defined and bound to an ecosystem")
        for name, profile in self.profiles.items():
            if not name.strip() or not profile.model_fields_set:
                raise ValueError("Profile names and rules must not be empty")
        return self

    def bound_rules(self) -> dict[str, PolicyRules]:
        """Override only explicitly configured fields, including explicit false."""
        defaults = self.model_dump(exclude={"profiles", "ecosystem_binding"})
        return {
            eco: PolicyRules(**(defaults | self.profiles[name].model_dump(exclude_unset=True)))
            for eco, name in self.ecosystem_binding.items()
        }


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

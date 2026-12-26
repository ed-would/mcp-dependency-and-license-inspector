import pytest

from mcp_dependency_inspector.core.report_diff import compare_reports

FINDING = {
    "type": "cve",
    "ecosystem": "npm",
    "package_name": "sample",
    "package_version": "1",
    "vulnerability_id": "OSV-1",
    "details": "High severity",
}


def report(*items):
    return {
        "compliant": not items,
        "packages_checked": 4,
        "violations_count": len(items),
        "violations": list(items),
        "demo_mode": False,
        "vulnerability_scan_status": "ok",
    }


def test_diff_counts_duplicates_and_ignores_order_and_wording():
    second = dict(FINDING, vulnerability_id="OSV-2")
    changed = dict(FINDING, details="New title", recommendation="Upgrade")
    before = report(FINDING, second, FINDING)
    assert compare_reports(before, report(second, changed, changed)) == {
        "added": [],
        "removed": [],
        "unchanged": 3,
    }
    diff = compare_reports(before, report(second))
    assert diff["removed"][0]["count"] == 2
    assert diff["unchanged"] == 1


@pytest.mark.parametrize(
    "change",
    [{"ecosystem": "pypi"}, {"package_version": "2"}, {"vulnerability_id": "OSV-2"}],
)
def test_diff_distinguishes_packages_and_advisories(change):
    diff = compare_reports(report(FINDING), report(dict(FINDING, **change)))
    assert len(diff["added"]) == len(diff["removed"]) == 1
    assert diff["unchanged"] == 0


@pytest.mark.parametrize(
    "bad",
    [
        {},
        dict(report(), compliant="true"),
        dict(report(), demo_mode=True),
        dict(report(), vulnerability_scan_status="incomplete"),
        dict(report(), vulnerability_scan_status="unavailable"),
        dict(report(), violations_count=1),
        dict(report(), compliant=False),
        report(dict(FINDING, ecosystem="unknown")),
        report(dict(FINDING, vulnerability_id=None)),
    ],
)
def test_diff_rejects_noncomparable_inputs(bad):
    with pytest.raises(ValueError):
        compare_reports(bad, report())
    with pytest.raises(ValueError):
        compare_reports(report(), bad)

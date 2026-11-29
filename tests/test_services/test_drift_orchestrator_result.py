from app.drift.engine import DriftResult
from app.services.drift_orchestrator import _scan_result


def test_scan_result_serializes_drift_result_to_fixed_schema():
    result = _scan_result(
        DriftResult(
            resource_id="resource-1",
            resource_type="aws_instance",
            is_drifted=True,
            severity="high",
            diffs={"size": {"desired": "small", "actual": "large"}},
            summary="Detected drift.",
        ),
        total_resources=3,
    )

    assert result["summary"] == {
        "total_resources": 3,
        "drifted_resources": 1,
        "severity_breakdown": {"high": 1},
    }
    assert result["drifts"][0]["resource_id"] == "resource-1"
    assert result["drifts"][0]["diffs"]["size"]["actual"] == "large"
    assert result["scanned_at"]


def test_scan_result_adds_external_items_and_updates_summary():
    external_item = {
        "resource_id": "external-1",
        "resource_type": "aws_instance",
        "diffs": {"resource": {"desired": None, "actual": {"id": "external-1"}}},
    }

    result = _scan_result([], total_resources=1, external_items=[external_item])

    assert result["drifts"] == [{
        **external_item,
        "classification": "externally_introduced",
        "severity": "critical",
        "is_drifted": True,
        "summary": "Externally introduced resource: exists in AWS but has no Terraform baseline.",
    }]
    assert result["summary"]["drifted_resources"] == 1
    assert result["summary"]["severity_breakdown"] == {"critical": 1}


def test_scan_result_does_not_duplicate_resource_ids():
    existing_item = {
        "resource_id": "external-1",
        "resource_type": "aws_instance",
        "is_drifted": True,
        "severity": "high",
        "summary": "Existing drift.",
    }

    result = _scan_result(
        [existing_item],
        total_resources=1,
        external_items=[{"resource_id": "external-1", "resource_type": "aws_instance"}],
    )

    assert result["drifts"] == [existing_item]
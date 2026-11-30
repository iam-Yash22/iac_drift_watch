import json

from app.drift import engine as drift_engine
from app.parsers import aws as aws_parser
from app.parsers.normalizer import normalize_resources
from app.services import drift_orchestrator


def test_missing_live_lambda_environment_values_are_not_exposed(caplog):
    secret = "missing-live-secret"
    caplog.set_level("INFO")
    state_resource = {
        "mode": "managed",
        "type": "aws_lambda_function",
        "name": "test_lambda",
        "instances": [
            {
                "attributes": {
                    "function_name": "missing-live-fn",
                    "arn": "arn:aws:lambda:us-east-1:123456789012:function:missing-live-fn",
                    "tags": {"Owner": "driftwatch"},
                    "environment": [{"variables": {"SECRET": secret}}],
                }
            }
        ],
    }

    baseline = drift_orchestrator._state_resource_to_baseline(state_resource)
    desired_resources = normalize_resources([baseline])
    comparison = drift_engine.compare_resources(
        desired_resources,
        [],
        missing_live_resource_types=("lambda_function",),
    )
    serialized_comparison = json.dumps(drift_orchestrator._drift_items(comparison))
    scan_result = drift_orchestrator._scan_result(comparison, total_resources=0)

    exposed_in = {
        "comparison": secret in serialized_comparison,
        "scan_result": secret in json.dumps(scan_result),
        "caplog": secret in caplog.text,
    }
    assert not any(exposed_in.values()), exposed_in

    drift = scan_result["drifts"][0]
    assert drift["summary"] == (
        "Resource exists in desired state but is missing from live state."
    )
    desired = drift["diffs"]["resource"]["desired"]
    assert desired == {
        "resource_id": "missing-live-fn",
        "resource_type": "lambda_function",
        "resource_name": "missing-live-fn",
        "arn": "arn:aws:lambda:us-east-1:123456789012:function:missing-live-fn",
        "tags": {"Owner": "driftwatch"},
    }


def test_missing_live_non_lambda_payload_is_unchanged():
    desired_resources = normalize_resources(
        [
            {
                "resource_type": "s3_bucket",
                "resource_name": "baseline-bucket",
                "resource_id": "baseline-bucket-id",
                "arn": "arn:aws:s3:::baseline-bucket",
                "attributes": {"policy": {"statement": "allow"}},
                "tags": {"Owner": "driftwatch"},
            }
        ]
    )

    comparison = drift_engine.compare_resources(
        desired_resources,
        [],
        missing_live_resource_types=("s3_bucket",),
    )
    desired = drift_orchestrator._drift_items(comparison)[0]["diffs"]["resource"]["desired"]

    assert desired == {
        "resource_id": "baseline-bucket-id",
        "resource_type": "s3_bucket",
        "resource_name": "baseline-bucket",
        "arn": "arn:aws:s3:::baseline-bucket",
        "properties": {"policy": {"statement": "allow"}},
        "tags": {"Owner": "driftwatch"},
    }
    assert comparison[0].summary == (
        "Resource exists in desired state but is missing from live state."
    )


def test_matched_lambda_configuration_drift_remains_detected():
    function_arn = "arn:aws:lambda:us-east-1:123456789012:function:matched-fn"
    state_resource = {
        "mode": "managed",
        "type": "aws_lambda_function",
        "name": "matched_fn",
        "instances": [
            {
                "attributes": {
                    "function_name": "matched-fn",
                    "arn": function_arn,
                    "tags": {},
                    "environment": [{"variables": {"MODE": "baseline"}}],
                }
            }
        ],
    }
    baseline = drift_orchestrator._state_resource_to_baseline(state_resource)
    desired_resources = normalize_resources([baseline])
    live_resources = aws_parser.normalize_live_resources(
        {
            "lambda_functions": [
                {
                    "FunctionName": "matched-fn",
                    "FunctionArn": function_arn,
                    "Tags": {},
                    "Environment": {"Variables": {"MODE": "changed"}},
                }
            ]
        }
    )

    comparison = drift_engine.compare_resources(
        desired_resources,
        live_resources,
        missing_live_resource_types=("lambda_function",),
    )

    assert len(comparison) == 1
    assert comparison[0].is_drifted is True
    assert "properties.lambda_environment.env:MODE" in comparison[0].diffs

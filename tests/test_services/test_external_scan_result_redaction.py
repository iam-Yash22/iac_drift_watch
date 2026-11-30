import json

import pytest

from app.drift.engine import compare_resources
from app.parsers.aws import normalize_live_resources
from app.services.drift_orchestrator import _drift_items, _scan_result


LAMBDA_ARN = "arn:aws:lambda:us-east-1:123456789012:function:external-test"
IAM_ROLE_ARN = "arn:aws:iam::123456789012:role/external-test"
ENVIRONMENT_SECRET = "s3cr3t-value"
POLICY_SECRET = "trust-policy-private-principal"


def _assert_not_serialized(value, forbidden, message):
    if forbidden in value:
        pytest.fail(message)


def _external_scan_result(collection_name, live_resource):
    normalized = normalize_live_resources({collection_name: [live_resource]})
    comparison = compare_resources([], normalized)
    return _scan_result(
        [],
        total_resources=1,
        external_items=_drift_items(comparison),
    )


def test_external_lambda_scan_result_excludes_environment_values():
    result = _external_scan_result(
        "lambda_functions",
        {
            "FunctionName": "external-test",
            "FunctionArn": LAMBDA_ARN,
            "Environment": {"Variables": {"SECRET": ENVIRONMENT_SECRET}},
            "Tags": {},
        },
    )

    serialized = json.dumps(result)
    external = result["drifts"][0]
    actual = external["diffs"]["resource"]["actual"]
    _assert_not_serialized(
        serialized,
        ENVIRONMENT_SECRET,
        "external Lambda environment value leaked into scan result",
    )
    assert external["classification"] == "externally_introduced"
    assert actual["resource_id"] == "external-test"
    assert actual["resource_type"] == "lambda_function"
    assert actual["arn"] == LAMBDA_ARN


def test_external_iam_role_scan_result_excludes_trust_policy():
    result = _external_scan_result(
        "iam_roles",
        {
            "RoleName": "external-test",
            "Arn": IAM_ROLE_ARN,
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": POLICY_SECRET},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
        },
    )

    serialized = json.dumps(result)
    external = result["drifts"][0]
    actual = external["diffs"]["resource"]["actual"]
    _assert_not_serialized(
        serialized,
        POLICY_SECRET,
        "external IAM trust-policy value leaked into scan result",
    )
    _assert_not_serialized(
        serialized,
        "AssumeRolePolicyDocument",
        "external IAM trust-policy document leaked into scan result",
    )
    assert external["classification"] == "externally_introduced"
    assert actual["resource_id"] == IAM_ROLE_ARN
    assert actual["resource_type"] == "iam_role"
    assert actual["arn"] == IAM_ROLE_ARN


def test_external_actual_keeps_only_case_insensitive_identity_aliases():
    external_item = {
        "resource_id": "external-test",
        "resource_type": "lambda_function",
        "diffs": {
            "resource": {
                "desired": None,
                "actual": {
                    "ID": "external-test",
                    "TYPE": "lambda_function",
                    "NAME": "external-test",
                    "ARN": LAMBDA_ARN,
                    "REGION": "us-east-1",
                    "TAGS": {"team": "platform"},
                    "Environment": {"Variables": {"SECRET": ENVIRONMENT_SECRET}},
                    "raw": {"secret": ENVIRONMENT_SECRET},
                },
            }
        },
    }

    result = _scan_result([], total_resources=1, external_items=[external_item])
    actual = result["drifts"][0]["diffs"]["resource"]["actual"]

    assert actual == {
        "ID": "external-test",
        "TYPE": "lambda_function",
        "NAME": "external-test",
        "ARN": LAMBDA_ARN,
        "REGION": "us-east-1",
        "TAGS": {"team": "platform"},
    }
    _assert_not_serialized(
        json.dumps(result),
        ENVIRONMENT_SECRET,
        "external Lambda attributes leaked into scan result",
    )


def test_ordinary_drift_items_are_not_sanitized():
    ordinary_item = {
        "resource_id": "ordinary-test",
        "resource_type": "lambda_function",
        "diffs": {
            "resource": {
                "desired": None,
                "actual": {"runtime": "python3.12"},
            }
        },
    }

    result = _scan_result([ordinary_item], total_resources=1, external_items=[])

    assert result["drifts"] == [ordinary_item]

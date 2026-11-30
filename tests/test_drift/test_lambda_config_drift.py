import json
import logging

import pytest

from app.drift import comparators, engine as drift_engine
from app.parsers import aws as aws_parser
from app.parsers.normalizer import NormalizedResource, normalize_resources
from app.services import drift_orchestrator


FUNCTION_NAME = "driftwatch-test-fn"
FUNCTION_ARN = "arn:aws:lambda:us-east-1:123456789012:function:driftwatch-test-fn"


def _normalized_pair(desired_attributes=None, live_attributes=None, desired_tags=None, live_tags=None):
    terraform_attributes = {
        "function_name": FUNCTION_NAME,
        "arn": FUNCTION_ARN,
        "tags": desired_tags or {},
        **(desired_attributes or {}),
    }
    state_resource = {
        "mode": "managed",
        "type": "aws_lambda_function",
        "name": "test_fn",
        "instances": [{"attributes": terraform_attributes}],
    }
    desired_baseline = drift_orchestrator._state_resource_to_baseline(state_resource)
    desired = normalize_resources([desired_baseline])[0]

    live_function = {
        "FunctionName": FUNCTION_NAME,
        "FunctionArn": FUNCTION_ARN,
        "Tags": live_tags or {},
        **(live_attributes or {}),
    }
    live = aws_parser.normalize_live_resources(
        {"lambda_functions": [live_function]}
    )[0]
    return desired, live


def _compare_pair(desired_attributes=None, live_attributes=None, desired_tags=None, live_tags=None):
    desired, live = _normalized_pair(
        desired_attributes,
        live_attributes,
        desired_tags,
        live_tags,
    )
    results = drift_engine.compare_resources(
        [desired],
        [live],
        missing_live_resource_types=("lambda_function",),
    )
    assert len(results) == 1
    return results[0]


@pytest.mark.parametrize(
    ("desired_attributes", "live_attributes", "canonical_field"),
    [
        ({"memory_size": 128}, {"MemorySize": 256}, "lambda_memory_size"),
        ({"timeout": 10}, {"Timeout": 20}, "lambda_timeout"),
        ({"runtime": "python3.12"}, {"Runtime": "python3.11"}, "lambda_runtime"),
        ({"handler": "index.handler"}, {"Handler": "other.handler"}, "lambda_handler"),
        ({"role": "arn:aws:iam::123:role/old"}, {"Role": "arn:aws:iam::123:role/new"}, "lambda_role"),
        ({"description": "baseline"}, {"Description": "changed"}, "lambda_description"),
        ({"architectures": ["x86_64"]}, {"Architectures": ["arm64"]}, "lambda_architectures"),
        ({"package_type": "Zip"}, {"PackageType": "Image"}, "lambda_package_type"),
        ({"layers": ["arn:aws:lambda:us-east-1:123:layer:old:1"]},
         {"Layers": [{"Arn": "arn:aws:lambda:us-east-1:123:layer:new:1"}]},
         "lambda_layers"),
        ({"kms_key_arn": "arn:aws:kms:us-east-1:123:key/old"},
         {"KMSKeyArn": "arn:aws:kms:us-east-1:123:key/new"},
         "lambda_kms_key_arn"),
        ({"ephemeral_storage": [{"size": 512}]},
         {"EphemeralStorage": {"Size": 1024}},
         "lambda_ephemeral_storage"),
        ({"tracing_config": [{"mode": "Active"}]},
         {"TracingConfig": {"Mode": "PassThrough"}},
         "lambda_tracing_mode"),
        ({"vpc_config": [{"subnet_ids": ["subnet-old"], "security_group_ids": ["sg-1"]}]},
         {"VpcConfig": {"SubnetIds": ["subnet-new"], "SecurityGroupIds": ["sg-1"]}},
         "lambda_vpc_subnet_ids"),
        ({"vpc_config": [{"subnet_ids": ["subnet-1"], "security_group_ids": ["sg-old"]}]},
         {"VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-new"]}},
         "lambda_vpc_security_group_ids"),
        ({"dead_letter_config": [{"target_arn": "arn:aws:sqs:us-east-1:123:old"}]},
         {"DeadLetterConfig": {"TargetArn": "arn:aws:sqs:us-east-1:123:new"}},
         "lambda_dead_letter_target_arn"),
    ],
    ids=[
        "memory-size",
        "timeout",
        "runtime",
        "handler",
        "role",
        "description",
        "architectures",
        "package-type",
        "layers",
        "kms-key",
        "ephemeral-storage",
        "tracing-mode",
        "vpc-subnets",
        "vpc-security-groups",
        "dead-letter-target",
    ],
)
def test_lambda_configuration_field_drift_is_detected(
    desired_attributes,
    live_attributes,
    canonical_field,
):
    result = _compare_pair(desired_attributes, live_attributes)

    assert result.is_drifted is True
    assert any(path.startswith(f"properties.{canonical_field}") for path in result.diffs)


@pytest.mark.parametrize(
    ("desired_variables", "live_variables"),
    [
        ({"EXISTING": "same"}, {"EXISTING": "same", "ADDED": "live"}),
        ({"REMOVED": "baseline", "EXISTING": "same"}, {"EXISTING": "same"}),
        ({"TOKEN": "baseline-value"}, {"TOKEN": "changed-value"}),
    ],
    ids=["variable-added-live", "variable-removed-live", "variable-value-changed"],
)
def test_lambda_environment_variable_drift_is_detected(desired_variables, live_variables):
    result = _compare_pair(
        {"environment": [{"variables": desired_variables}]},
        {"Environment": {"Variables": live_variables}},
    )

    assert result.is_drifted is True
    assert any(path.startswith("properties.lambda_environment.env:") for path in result.diffs)


def test_lambda_environment_variable_names_id_and_name_are_not_ignored():
    result = _compare_pair(
        {"environment": [{"variables": {"id": "old-id", "name": "old-name"}}]},
        {"Environment": {"Variables": {"id": "new-id", "name": "new-name"}}},
    )

    assert result.is_drifted is True
    assert "properties.lambda_environment.env:id" in result.diffs
    assert "properties.lambda_environment.env:name" in result.diffs


def test_lambda_baseline_without_environment_detects_live_variable():
    result = _compare_pair(
        {},
        {"Environment": {"Variables": {"LIVE_ONLY": "present"}}},
    )

    assert result.is_drifted is True
    assert "properties.lambda_environment.env:LIVE_ONLY" in result.diffs


def test_identical_terraform_and_aws_environment_shapes_have_no_drift():
    result = _compare_pair(
        {"environment": [{"variables": {"MODE": "safe"}}]},
        {"Environment": {"Variables": {"MODE": "safe"}}},
    )

    assert result.is_drifted is False
    assert result.diffs == {}


def test_environment_values_are_hashed_and_not_logged_or_returned_in_diffs(caplog):
    desired_secret = "baseline-super-secret-value"
    live_secret = "live-super-secret-value"
    caplog.set_level(logging.INFO)

    exception_text = ""
    try:
        result = _compare_pair(
            {"environment": [{"variables": {"TOKEN": desired_secret}}]},
            {"Environment": {"Variables": {"TOKEN": live_secret}}},
        )
    except Exception as exc:
        exception_text = str(exc)
        result = None

    assert desired_secret not in exception_text
    assert live_secret not in exception_text
    assert result is not None
    serialized_diffs = json.dumps(result.diffs)
    assert result.is_drifted is True
    assert "hmac:" in serialized_diffs
    assert desired_secret not in serialized_diffs
    assert live_secret not in serialized_diffs
    assert desired_secret not in caplog.text
    assert live_secret not in caplog.text


def test_unreadable_live_environment_is_unknown_and_warns_once(caplog):
    secret_value = "do-not-log-this-environment-value"
    caplog.set_level(logging.WARNING)

    result = _compare_pair(
        {"environment": [{"variables": {"TOKEN": secret_value}}]},
        {"Environment": {"Error": "KMSAccessDeniedException"}},
    )

    assert result.is_drifted is False
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert secret_value not in caplog.text


def test_lambda_ignores_aws_managed_and_terraform_shape_noise():
    result = _compare_pair(
        {
            "runtime": "python3.12",
            "handler": "index.handler",
            "memory_size": 128,
            "timeout": 10,
        },
        {
            "Runtime": "python3.12",
            "Handler": "index.handler",
            "MemorySize": 128,
            "Timeout": 10,
            "LastModified": "2026-01-01T00:00:00.000+0000",
            "CodeSha256": "different-hash",
            "Version": "$LATEST",
            "State": "Active",
            "LastUpdateStatus": "Successful",
            "QualifiedArn": "arn:qualified",
            "InvokeArn": "arn:invoke",
            "QualifiedInvokeArn": "arn:qualified-invoke",
        },
    )

    assert result.is_drifted is False
    assert result.diffs == {}


def test_desired_none_skips_field_and_missing_live_value_is_drift():
    skipped = _compare_pair(
        {"runtime": None},
        {"Runtime": "python3.12"},
    )
    missing_live = _compare_pair(
        {"runtime": "python3.12"},
        {},
    )

    assert skipped.is_drifted is False
    assert missing_live.is_drifted is True
    assert "properties.lambda_runtime" in missing_live.diffs


def test_none_empty_string_and_none_empty_list_equivalences():
    result = _compare_pair(
        {"description": "", "architectures": None, "environment": None, "layers": None},
        {
            "Architectures": [],
            "Environment": {"Variables": {}},
            "Layers": [],
        },
    )

    assert result.is_drifted is False


def test_int_like_lambda_configuration_values_are_equivalent():
    result = _compare_pair(
        {"memory_size": "256"},
        {"MemorySize": 256},
    )

    assert result.is_drifted is False


def test_absent_lambda_layers_are_compared_as_empty_lists():
    result = _compare_pair(
        {},
        {"Layers": []},
    )

    assert result.is_drifted is False


def test_lambda_tag_only_drift_remains_detected():
    result = _compare_pair(
        {},
        {},
        {"Application": "IaC DriftWatch"},
        {"Application": "manual", "drift-test": "manual-change"},
    )

    assert result.is_drifted is True
    assert result.diffs["tags.Application"] == {
        "desired": "IaC DriftWatch",
        "actual": "manual",
    }
    assert result.diffs["tags.drift-test"] == {
        "desired": None,
        "actual": "manual-change",
    }


def test_non_lambda_resource_comparison_is_unchanged():
    desired = NormalizedResource(
        resource_type="ec2_instance",
        resource_name="web",
        resource_id="i-123",
        attributes={"instance_type": "t3.micro"},
    )
    actual = NormalizedResource(
        resource_type="ec2_instance",
        resource_name="web",
        resource_id="i-123",
        attributes={"instance_type": "t3.small"},
    )

    result = drift_engine.compare_resources([desired], [actual])[0]

    assert result.is_drifted is True
    assert result.diffs["properties.instance_type"] == {
        "desired": "t3.micro",
        "actual": "t3.small",
    }


def test_matched_lambda_configuration_drift_is_not_reported_as_external():
    result = _compare_pair(
        {"timeout": 10},
        {"Timeout": 20},
    )

    assert result.is_drifted is True
    assert "Externally introduced" not in result.summary


def test_unmatched_lambda_environment_values_are_not_returned_or_logged(caplog):
    secret_value = "unmatched-lambda-environment-secret"
    caplog.set_level(logging.INFO)
    live = aws_parser.normalize_live_resources(
        {
            "lambda_functions": [
                {
                    "FunctionName": FUNCTION_NAME,
                    "FunctionArn": FUNCTION_ARN,
                    "Environment": {"Variables": {"TOKEN": secret_value}},
                    "Tags": {"team": "platform"},
                }
            ]
        }
    )[0]

    result = drift_engine.compare_resources([], [live])[0]

    serialized_diffs = json.dumps(result.diffs)
    assert result.is_drifted is True
    assert result.summary == "Manually introduced resource: exists in AWS but has no Terraform baseline."
    assert result.diffs["resource"]["actual"]["resource_id"] == FUNCTION_NAME
    assert result.diffs["resource"]["actual"]["tags"] == {"team": "platform"}
    assert secret_value not in serialized_diffs
    assert secret_value not in caplog.text


def test_lambda_comparison_keys_are_not_in_ignore_list():
    assert not any(
        key.startswith("lambda_")
        for key in comparators.ignored_fields("lambda_function")
    )

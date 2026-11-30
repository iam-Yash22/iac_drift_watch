from app.drift.comparators import (
    compare_instance_fields,
    compare_s3_bucket_fields,
    ignored_fields,
)
from app.drift.engine import NormalizedResource, compare


def test_s3_security_configuration_changes_are_not_ignored():
    desired = {
        "versioning": {"enabled": False},
        "encryption": {"algorithm": "AES256"},
        "policy": {"statement": "allow"},
    }
    actual = {
        "versioning": {"enabled": True},
        "encryption": {"algorithm": "aws:kms"},
        "policy": {"statement": "deny"},
    }

    assert compare_s3_bucket_fields(desired, actual) is False
    assert not {"versioning", "encryption", "policy"} & ignored_fields("aws_s3_bucket")


def test_instance_configuration_changes_are_not_ignored():
    desired = {
        "user_data": "echo original",
        "availability_zone": "us-east-1a",
        "vpc_security_group_ids": ["sg-original"],
    }
    actual = {
        "user_data": "echo changed",
        "availability_zone": "us-east-1b",
        "vpc_security_group_ids": ["sg-changed"],
    }

    assert compare_instance_fields(desired, actual) is False


def test_engine_uses_the_same_generated_field_ignores_as_comparators():
    desired = NormalizedResource(
        resource_type="aws_s3_bucket",
        properties={"versioning": {"enabled": False}, "arn": "arn:old"},
    )
    actual = NormalizedResource(
        resource_type="aws_s3_bucket",
        properties={"versioning": {"enabled": True}, "arn": "arn:new"},
    )

    result = compare(desired, actual)

    assert result.is_drifted is True
    assert result.diffs == {
        "properties.versioning.enabled": {
            "desired": False,
            "actual": True,
        }
    }

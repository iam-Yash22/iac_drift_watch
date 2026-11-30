import hashlib
import hmac
from collections.abc import Mapping
from typing import Any, Dict, Optional, Tuple

from app.core.config import settings
from app.core.logging_config import get_logger


logger = get_logger(__name__)

_DIRECT_FIELDS = {
    "lambda_runtime": "runtime",
    "lambda_handler": "handler",
    "lambda_memory_size": "memory_size",
    "lambda_timeout": "timeout",
    "lambda_role": "role",
    "lambda_description": "description",
    "lambda_architectures": "architectures",
    "lambda_package_type": "package_type",
    "lambda_layers": "layers",
    "lambda_kms_key_arn": "kms_key_arn",
}
_STRING_FIELDS = {
    "lambda_runtime",
    "lambda_handler",
    "lambda_role",
    "lambda_description",
    "lambda_package_type",
    "lambda_kms_key_arn",
    "lambda_tracing_mode",
    "lambda_dead_letter_target_arn",
}
_LIST_FIELDS = {
    "lambda_architectures",
    "lambda_layers",
    "lambda_vpc_subnet_ids",
    "lambda_vpc_security_group_ids",
}


def _find(mapping: Any, key: str) -> Tuple[bool, Any]:
    if not isinstance(mapping, Mapping):
        return False, None
    expected = key.replace("_", "").casefold()
    for candidate, value in mapping.items():
        if str(candidate).replace("_", "").casefold() == expected:
            return True, value
    return False, None


def _unwrap_block(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _nested_value(attributes: Mapping[str, Any], parent: str, child: str) -> Tuple[bool, Any]:
    present, block = _find(attributes, parent)
    if not present:
        return False, None
    block = _unwrap_block(block)
    return _find(block, child)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _normalize_string(value: Any) -> Optional[Any]:
    if value is None or value == "":
        return None
    return value


def _normalize_integer(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return value
    return value


def _normalize_layers(value: Any) -> list[str]:
    layers = []
    for item in _as_list(value):
        if isinstance(item, Mapping):
            present, item = _find(item, "Arn")
            if not present:
                continue
        if item is not None:
            layers.append(str(item))
    return sorted(layers)


def _normalize_list(value: Any) -> list[str]:
    return sorted(str(item) for item in _as_list(value) if item is not None)


def _environment_block(attributes: Mapping[str, Any]) -> Tuple[bool, Any]:
    present, block = _find(attributes, "environment")
    if not present:
        return False, None
    block = _unwrap_block(block)
    variables_present, variables = _find(block, "variables")
    if variables_present:
        return True, variables
    return True, block


def _environment_unknown(attributes: Mapping[str, Any]) -> bool:
    present, block = _find(attributes, "environment")
    if not present:
        return False
    block = _unwrap_block(block)
    error_present, error = _find(block, "Error")
    variables_present, _ = _find(block, "Variables")
    return error_present and error is not None and not variables_present


def _environment_digest(value: Any) -> str:
    raw_value = str(value).encode("utf-8")
    configured_secret = settings.security.secret_key
    secret = (
        configured_secret.get_secret_value()
        if hasattr(configured_secret, "get_secret_value")
        else configured_secret
    )
    if isinstance(secret, str) and secret:
        digest = hmac.new(secret.encode("utf-8"), raw_value, hashlib.sha256).hexdigest()
    else:
        digest = hashlib.sha256(raw_value).hexdigest()
    return f"hmac:{digest[:16]}" if isinstance(secret, str) and secret else f"sha256:{digest[:16]}"


def _normalize_environment(value: Any) -> Dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    return {
        f"env:{key}": _environment_digest(item)
        for key, item in sorted(value.items(), key=lambda entry: str(entry[0]))
    }


def _extract(attributes: Mapping[str, Any], field: str) -> Tuple[bool, Any]:
    if field in _DIRECT_FIELDS:
        return _find(attributes, _DIRECT_FIELDS[field])
    if field == "lambda_ephemeral_storage":
        return _nested_value(attributes, "ephemeral_storage", "size")
    if field == "lambda_tracing_mode":
        return _nested_value(attributes, "tracing_config", "mode")
    if field == "lambda_vpc_subnet_ids":
        present, value = _nested_value(attributes, "vpc_config", "subnet_ids")
        if present:
            return present, value
        return _find(attributes, "vpc_subnet_ids")
    if field == "lambda_vpc_security_group_ids":
        present, value = _nested_value(attributes, "vpc_config", "security_group_ids")
        if present:
            return present, value
        return _find(attributes, "vpc_security_group_ids")
    if field == "lambda_dead_letter_target_arn":
        present, value = _nested_value(attributes, "dead_letter_config", "target_arn")
        if present:
            return present, value
        return _find(attributes, "dead_letter_target_arn")
    if field == "lambda_environment":
        return _environment_block(attributes)
    return False, None


def _canonical_value(field: str, value: Any) -> Any:
    if field in _STRING_FIELDS:
        return _normalize_string(value)
    if field in {"lambda_memory_size", "lambda_timeout", "lambda_ephemeral_storage"}:
        return _normalize_integer(value)
    if field == "lambda_layers":
        return _normalize_layers(value)
    if field in _LIST_FIELDS:
        return _normalize_list(value)
    if field == "lambda_environment":
        return _normalize_environment(value)
    return value


def canonicalize_lambda_pair(
    desired_attrs: dict,
    live_attrs: dict,
) -> tuple[dict, dict]:
    """Canonicalize Terraform and AWS Lambda attributes for comparison."""
    desired_source = desired_attrs if isinstance(desired_attrs, Mapping) else {}
    live_source = live_attrs if isinstance(live_attrs, Mapping) else {}
    desired: Dict[str, Any] = {}
    live: Dict[str, Any] = {}

    environment_unknown = _environment_unknown(live_source)
    if environment_unknown:
        logger.warning("Lambda environment is unreadable; skipping environment comparison")

    fields = (*_DIRECT_FIELDS.keys(), "lambda_ephemeral_storage", "lambda_tracing_mode",
              "lambda_vpc_subnet_ids", "lambda_vpc_security_group_ids",
              "lambda_dead_letter_target_arn", "lambda_environment")
    for field in fields:
        desired_present, desired_value = _extract(desired_source, field)
        if field == "lambda_environment" and (not desired_present or desired_value is None):
            desired_value = {}
            desired_present = True
        elif field == "lambda_layers" and (not desired_present or desired_value is None):
            desired_value = []
            desired_present = True
        if not desired_present or desired_value is None:
            continue
        if field == "lambda_environment" and environment_unknown:
            continue

        live_present, live_value = _extract(live_source, field)
        if not live_present or live_value is None:
            if field in _LIST_FIELDS or field == "lambda_environment":
                live_value = []
                if field == "lambda_environment":
                    live_value = {}
            else:
                live_value = None

        desired[field] = _canonical_value(field, desired_value)
        live[field] = _canonical_value(field, live_value)

    return desired, live

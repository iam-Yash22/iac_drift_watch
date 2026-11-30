import json
import sys
from collections.abc import Mapping
from pathlib import Path

import boto3


PROFILE = "driftwatch-admin"
REGION = "us-east-1"
EC2_INSTANCE_ID = "i-08b1029548fc82f67"
LAMBDA_FUNCTION_NAME = "driftwatch-test-fn"
IAM_ROLE_NAME = "driftwatch-test-lambda-exec"
TERRAFORM_DIR = Path(__file__).resolve().parent / "terraform"
LAMBDA_CONFIG_DRIFT_KEY = "DRIFTWATCH_TEST_DRIFT"
LAMBDA_CONFIG_WAITER_CONFIG = {"Delay": 2, "MaxAttempts": 60}

session = boto3.Session(profile_name=PROFILE)
lambda_client = session.client("lambda", region_name=REGION)
iam_client = session.client("iam", region_name=REGION)
ec2_client = session.client("ec2", region_name=REGION)


def introduce_ec2_drift():
    print(f"Introducing drift: adding out-of-band tag to {EC2_INSTANCE_ID}")
    ec2_client.create_tags(
        Resources=[EC2_INSTANCE_ID],
        Tags=[{"Key": "drift-test", "Value": "manual-change"}],
    )
    print("Drift tag added.")


def revert_ec2_drift():
    print(f"Reverting drift: restoring baseline tags on {EC2_INSTANCE_ID}")
    ec2_client.delete_tags(
        Resources=[EC2_INSTANCE_ID],
        Tags=[{"Key": "drift-test"}],
    )
    print("Drift tag removed.")


def _load_lambda_baseline():
    state_path = TERRAFORM_DIR / "terraform.tfstate"
    document = json.loads(state_path.read_text(encoding="utf-8"))
    for resource in document.get("resources", []):
        if resource.get("mode") != "managed" or resource.get("type") != "aws_lambda_function":
            continue
        for instance in resource.get("instances", []):
            attributes = instance.get("attributes", {})
            if attributes.get("function_name") == LAMBDA_FUNCTION_NAME:
                tags = attributes.get("tags") or {}
                return [{"Key": key, "Value": value} for key, value in tags.items()]
    raise RuntimeError(f"No Lambda baseline found for {LAMBDA_FUNCTION_NAME}")


def introduce_lambda_drift():
    print(f"Introducing drift: adding out-of-band tag to {LAMBDA_FUNCTION_NAME}")
    lambda_client.tag_resource(
        Resource=lambda_client.get_function(FunctionName=LAMBDA_FUNCTION_NAME)["Configuration"]["FunctionArn"],
        Tags={"drift-test": "manual-change"},
    )
    print("Drift tag added.")


def revert_lambda_drift():
    print(f"Reverting drift: restoring Terraform tags on {LAMBDA_FUNCTION_NAME}")
    function_arn = lambda_client.get_function(FunctionName=LAMBDA_FUNCTION_NAME)["Configuration"]["FunctionArn"]
    current = lambda_client.list_tags(Resource=function_arn).get("Tags", {})
    baseline = _load_lambda_baseline()
    remove_keys = [key for key in current if key not in {tag["Key"] for tag in baseline}]
    if remove_keys:
        lambda_client.untag_resource(Resource=function_arn, TagKeys=remove_keys)
    lambda_client.tag_resource(Resource=function_arn, Tags={tag["Key"]: tag["Value"] for tag in baseline})
    after = lambda_client.list_tags(Resource=function_arn).get("Tags", {})
    print("Restored tags:", [{"Key": key, "Value": value} for key, value in sorted(after.items())])


def _calculate_lambda_config_drift(memory_size, timeout, current_variables):
    memory_size = int(memory_size)
    timeout = int(timeout)
    if not isinstance(current_variables, Mapping):
        raise ValueError("Current Lambda environment variables are unavailable")

    new_memory_size = memory_size + 64
    if new_memory_size > 10240:
        new_memory_size = memory_size - 64

    new_timeout = timeout + 5
    if new_timeout > 900:
        new_timeout = timeout - 5

    new_variables = dict(current_variables)
    new_variables[LAMBDA_CONFIG_DRIFT_KEY] = "injected"
    return new_memory_size, new_timeout, new_variables


def _parse_lambda_config_baseline(document, function_name):
    for resource in document.get("resources", []):
        if resource.get("mode") != "managed" or resource.get("type") != "aws_lambda_function":
            continue
        for instance in resource.get("instances", []):
            attributes = instance.get("attributes", {})
            if attributes.get("function_name") != function_name:
                continue

            memory_size = attributes.get("memory_size")
            timeout = attributes.get("timeout")
            if memory_size is None:
                raise ValueError("Lambda baseline is missing memory_size")
            if timeout is None:
                raise ValueError("Lambda baseline is missing timeout")
            try:
                memory_size = int(memory_size)
                timeout = int(timeout)
            except (TypeError, ValueError) as exc:
                raise ValueError("Lambda baseline has invalid memory_size or timeout") from exc

            environment = attributes.get("environment")
            if isinstance(environment, (list, tuple)):
                environment = environment[0] if environment else None
            if environment is None:
                variables = {}
            elif isinstance(environment, Mapping):
                variables = environment.get("variables") or {}
                if not isinstance(variables, Mapping):
                    raise ValueError("Lambda baseline environment variables are invalid")
                variables = dict(variables)
            else:
                raise ValueError("Lambda baseline environment is invalid")

            return {
                "memory_size": memory_size,
                "timeout": timeout,
                "environment": variables,
            }
    raise ValueError(f"No Lambda baseline found for {function_name}")


def _load_lambda_config_baseline():
    state_path = TERRAFORM_DIR / "terraform.tfstate"
    document = json.loads(state_path.read_text(encoding="utf-8"))
    return _parse_lambda_config_baseline(document, LAMBDA_FUNCTION_NAME)


def _wait_for_lambda_configuration_update():
    waiter = lambda_client.get_waiter("function_updated_v2")
    waiter.wait(
        FunctionName=LAMBDA_FUNCTION_NAME,
        WaiterConfig=dict(LAMBDA_CONFIG_WAITER_CONFIG),
    )


def _read_lambda_configuration():
    configuration = lambda_client.get_function_configuration(
        FunctionName=LAMBDA_FUNCTION_NAME,
    )
    if configuration.get("LastUpdateStatus") == "InProgress":
        _wait_for_lambda_configuration_update()
        configuration = lambda_client.get_function_configuration(
            FunctionName=LAMBDA_FUNCTION_NAME,
        )
    if configuration.get("LastUpdateStatus") == "InProgress":
        raise RuntimeError("Lambda configuration update did not finish before the waiter timed out")
    return configuration


def _lambda_configuration_numbers(configuration):
    try:
        return int(configuration["MemorySize"]), int(configuration["Timeout"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("Lambda configuration is missing MemorySize or Timeout") from exc


def _lambda_environment_variables(configuration):
    environment = configuration.get("Environment") or {}
    if not isinstance(environment, Mapping):
        raise RuntimeError("Current Lambda environment is unavailable")
    if environment.get("Error") and "Variables" not in environment:
        return None
    variables = environment.get("Variables") or {}
    if not isinstance(variables, Mapping):
        raise RuntimeError("Current Lambda environment variables are unavailable")
    return dict(variables)


def _format_environment_keys(variables):
    if variables is None:
        return "unavailable"
    return ", ".join(sorted(str(key) for key in variables)) or "(none)"


def introduce_lambda_config_drift(dry_run=False):
    try:
        current = _read_lambda_configuration()
        current_memory_size, current_timeout = _lambda_configuration_numbers(current)
        current_variables = _lambda_environment_variables(current)
        if current_variables is None:
            raise RuntimeError("Cannot safely merge the unreadable current Lambda environment")
        if LAMBDA_CONFIG_DRIFT_KEY in current_variables:
            print("Lambda configuration drift is already introduced.")
            return 0
        new_memory_size, new_timeout, new_variables = _calculate_lambda_config_drift(
            current_memory_size,
            current_timeout,
            current_variables,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"Unable to prepare Lambda configuration drift: {exc}")
        return 1

    if dry_run:
        print("Dry run: Lambda configuration drift plan")
        print(f"MemorySize: {current_memory_size} -> {new_memory_size}")
        print(f"Timeout: {current_timeout} -> {new_timeout}")
        print(f"Environment variable key to add: {LAMBDA_CONFIG_DRIFT_KEY}")
        return 0

    lambda_client.update_function_configuration(
        FunctionName=LAMBDA_FUNCTION_NAME,
        MemorySize=new_memory_size,
        Timeout=new_timeout,
        Environment={"Variables": new_variables},
    )
    _wait_for_lambda_configuration_update()
    print("Lambda configuration drift introduced.")
    print(f"MemorySize: {current_memory_size} -> {new_memory_size}")
    print(f"Timeout: {current_timeout} -> {new_timeout}")
    print("Environment variable keys:", _format_environment_keys(new_variables))
    return 0


def revert_lambda_config_drift(dry_run=False):
    try:
        baseline = _load_lambda_config_baseline()
    except (OSError, ValueError) as exc:
        print(f"Unable to load Lambda configuration baseline: {exc}")
        return 1

    try:
        current = _read_lambda_configuration()
        current_memory_size, current_timeout = _lambda_configuration_numbers(current)
        current_variables = _lambda_environment_variables(current)
    except (RuntimeError, ValueError) as exc:
        print(f"Unable to read current Lambda configuration: {exc}")
        return 1

    baseline_memory_size = baseline["memory_size"]
    baseline_timeout = baseline["timeout"]
    baseline_variables = baseline["environment"]
    if dry_run:
        print("Dry run: Lambda configuration revert plan")
        print(f"MemorySize: {current_memory_size} -> {baseline_memory_size}")
        print(f"Timeout: {current_timeout} -> {baseline_timeout}")
        print("Current environment variable keys:", _format_environment_keys(current_variables))
        print("Baseline environment variable keys:", _format_environment_keys(baseline_variables))
        return 0

    lambda_client.update_function_configuration(
        FunctionName=LAMBDA_FUNCTION_NAME,
        MemorySize=baseline_memory_size,
        Timeout=baseline_timeout,
        Environment={"Variables": baseline_variables},
    )
    _wait_for_lambda_configuration_update()
    print("Lambda configuration drift reverted.")
    print(f"MemorySize: {current_memory_size} -> {baseline_memory_size}")
    print(f"Timeout: {current_timeout} -> {baseline_timeout}")
    print("Current environment variable keys:", _format_environment_keys(current_variables))
    print("Baseline environment variable keys:", _format_environment_keys(baseline_variables))
    return 0


def _load_iam_role_baseline():
    state_path = TERRAFORM_DIR / "terraform.tfstate"
    document = json.loads(state_path.read_text(encoding="utf-8"))
    for resource in document.get("resources", []):
        if resource.get("mode") != "managed" or resource.get("type") != "aws_iam_role":
            continue
        for instance in resource.get("instances", []):
            attributes = instance.get("attributes", {})
            if attributes.get("name") == IAM_ROLE_NAME:
                return attributes.get("tags") or {}
    raise RuntimeError(f"No IAM role baseline found for {IAM_ROLE_NAME}")


def introduce_iam_role_drift():
    print(f"Introducing drift: adding out-of-band tag to {IAM_ROLE_NAME}")
    iam_client.tag_role(
        RoleName=IAM_ROLE_NAME,
        Tags=[{"Key": "drift-test", "Value": "manual-change"}],
    )
    print("Drift tag added.")


def revert_iam_role_drift():
    print(f"Reverting drift: restoring Terraform tags on {IAM_ROLE_NAME}")
    current = iam_client.list_role_tags(RoleName=IAM_ROLE_NAME).get("Tags", [])
    baseline = _load_iam_role_baseline()
    baseline_keys = set(baseline)
    remove_keys = [tag["Key"] for tag in current if tag["Key"] not in baseline_keys]
    if remove_keys:
        iam_client.untag_role(RoleName=IAM_ROLE_NAME, TagKeys=remove_keys)
    iam_client.tag_role(
        RoleName=IAM_ROLE_NAME,
        Tags=[{"Key": key, "Value": value} for key, value in baseline.items()],
    )
    after = iam_client.list_role_tags(RoleName=IAM_ROLE_NAME).get("Tags", [])
    print("Restored tags:", sorted(after, key=lambda tag: tag["Key"]))


ACTIONS = {
    "introduce-ec2": introduce_ec2_drift,
    "revert-ec2": revert_ec2_drift,
    "introduce-lambda": introduce_lambda_drift,
    "revert-lambda": revert_lambda_drift,
    "introduce-iam-role": introduce_iam_role_drift,
    "revert-iam-role": revert_iam_role_drift,
    "introduce-lambda-config": introduce_lambda_config_drift,
    "revert-lambda-config": revert_lambda_config_drift,
}

LAMBDA_CONFIG_ACTIONS = {"introduce-lambda-config", "revert-lambda-config"}


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else list(argv)
    if arguments and arguments[0] in LAMBDA_CONFIG_ACTIONS and len(arguments) in {1, 2}:
        if len(arguments) == 2 and arguments[1] != "--dry-run":
            pass
        else:
            return ACTIONS[arguments[0]](dry_run=len(arguments) == 2)

    if len(arguments) == 1 and arguments[0] in ACTIONS:
        if arguments[0] in LAMBDA_CONFIG_ACTIONS:
            return ACTIONS[arguments[0]]()
        ACTIONS[arguments[0]]()
        return 0

    print(f"Usage: python {sys.argv[0]} {{{'|'.join(ACTIONS)}}} [--dry-run]")
    return 1


if __name__ == "__main__":
    sys.exit(main())
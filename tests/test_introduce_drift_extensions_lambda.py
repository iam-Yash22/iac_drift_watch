import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "introduce_drift_extensions.py"
LIVE_SECRET = "live-env-value-do-not-print"
BASELINE_SECRET = "baseline-env-value-do-not-print"


@pytest.fixture
def drift_script(monkeypatch, tmp_path):
    lambda_client = Mock()
    session = Mock()
    clients = {
        "lambda": lambda_client,
        "iam": Mock(),
        "ec2": Mock(),
    }
    session.client.side_effect = lambda service, **kwargs: clients[service]
    fake_boto3 = SimpleNamespace(Session=Mock(return_value=session))
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)

    module_name = "introduce_drift_extensions_lambda_test"
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module_name, module)
    spec.loader.exec_module(module)
    module.TERRAFORM_DIR = tmp_path
    return module, lambda_client


def _live_configuration(
    memory_size=128,
    timeout=10,
    variables=None,
    status="Successful",
):
    return {
        "LastUpdateStatus": status,
        "MemorySize": memory_size,
        "Timeout": timeout,
        "Environment": {"Variables": variables or {}},
    }


def _terraform_document(function_name, attributes=None):
    attrs = {
        "function_name": function_name,
        "memory_size": 128,
        "timeout": 10,
        **(attributes or {}),
    }
    return {
        "resources": [
            {
                "mode": "managed",
                "type": "aws_lambda_function",
                "name": "test_fn",
                "instances": [{"attributes": attrs}],
            }
        ]
    }


def _write_terraform_state(module, document):
    state_path = module.TERRAFORM_DIR / "terraform.tfstate"
    state_path.write_text(json.dumps(document), encoding="utf-8")


def test_calculates_lambda_memory_timeout_and_merges_environment(drift_script):
    module, _ = drift_script
    memory_size, timeout, variables = module._calculate_lambda_config_drift(
        128,
        10,
        {"KEEP": "live-one", "ALSO_KEEP": "live-two"},
    )

    assert (memory_size, timeout) == (192, 15)
    assert variables == {
        "KEEP": "live-one",
        "ALSO_KEEP": "live-two",
        "DRIFTWATCH_TEST_DRIFT": "injected",
    }


@pytest.mark.parametrize(
    ("current", "expected"),
    [(10176, 10240), (10240, 10176)],
)
def test_memory_calculation_respects_10240_boundary(drift_script, current, expected):
    module, _ = drift_script

    memory_size, _, _ = module._calculate_lambda_config_drift(current, 10, {})

    assert memory_size == expected


@pytest.mark.parametrize(
    ("current", "expected"),
    [(895, 900), (900, 895)],
)
def test_timeout_calculation_respects_900_boundary(drift_script, current, expected):
    module, _ = drift_script

    _, timeout, _ = module._calculate_lambda_config_drift(128, current, {})

    assert timeout == expected


def test_parses_lambda_tfstate_configuration_and_empty_environment(drift_script):
    module, _ = drift_script
    document = _terraform_document(
        module.LAMBDA_FUNCTION_NAME,
        {
            "memory_size": 256,
            "timeout": 45,
            "environment": [{"variables": {"BASE": BASELINE_SECRET}}],
        },
    )

    baseline = module._parse_lambda_config_baseline(document, module.LAMBDA_FUNCTION_NAME)
    empty_environment = module._parse_lambda_config_baseline(
        _terraform_document(module.LAMBDA_FUNCTION_NAME),
        module.LAMBDA_FUNCTION_NAME,
    )

    assert baseline == {
        "memory_size": 256,
        "timeout": 45,
        "environment": {"BASE": BASELINE_SECRET},
    }
    assert empty_environment["environment"] == {}


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"resources": []}, "No Lambda baseline found"),
        (
            _terraform_document("driftwatch-test-fn", {"memory_size": None}),
            "missing memory_size",
        ),
        (
            _terraform_document("driftwatch-test-fn", {"timeout": None}),
            "missing timeout",
        ),
    ],
)
def test_revert_missing_baseline_data_exits_without_aws_changes(
    drift_script,
    document,
    message,
    capsys,
):
    module, lambda_client = drift_script
    _write_terraform_state(module, document)

    status = module.revert_lambda_config_drift()

    output = capsys.readouterr()
    assert status == 1
    assert message in output.out
    lambda_client.get_function_configuration.assert_not_called()
    lambda_client.update_function_configuration.assert_not_called()


def test_introduce_config_already_present_exits_without_update(drift_script, capsys):
    module, lambda_client = drift_script
    lambda_client.get_function_configuration.return_value = _live_configuration(
        variables={
            "KEEP": LIVE_SECRET,
            "DRIFTWATCH_TEST_DRIFT": "already-set-secret",
        }
    )

    status = module.introduce_lambda_config_drift()

    output = capsys.readouterr()
    assert status == 0
    assert "already introduced" in output.out
    assert LIVE_SECRET not in output.out + output.err
    assert "already-set-secret" not in output.out + output.err
    lambda_client.update_function_configuration.assert_not_called()


def test_introduce_config_merges_environment_and_updates_once(drift_script, capsys):
    module, lambda_client = drift_script
    lambda_client.get_function_configuration.return_value = _live_configuration(
        variables={"KEEP": LIVE_SECRET, "ALSO_KEEP": "other-live-secret"}
    )

    status = module.introduce_lambda_config_drift()

    output = capsys.readouterr()
    assert status == 0
    lambda_client.update_function_configuration.assert_called_once_with(
        FunctionName=module.LAMBDA_FUNCTION_NAME,
        MemorySize=192,
        Timeout=15,
        Environment={
            "Variables": {
                "KEEP": LIVE_SECRET,
                "ALSO_KEEP": "other-live-secret",
                "DRIFTWATCH_TEST_DRIFT": "injected",
            }
        },
    )
    assert LIVE_SECRET not in output.out + output.err
    assert "other-live-secret" not in output.out + output.err
    assert "injected" not in output.out + output.err
    assert "DRIFTWATCH_TEST_DRIFT" in output.out


def test_introduce_config_dry_run_does_not_update(drift_script, capsys):
    module, lambda_client = drift_script
    lambda_client.get_function_configuration.return_value = _live_configuration(
        variables={"KEEP": LIVE_SECRET}
    )

    status = module.main(["introduce-lambda-config", "--dry-run"])

    output = capsys.readouterr()
    assert status == 0
    assert "192" in output.out and "15" in output.out
    assert "DRIFTWATCH_TEST_DRIFT" in output.out
    assert LIVE_SECRET not in output.out + output.err
    lambda_client.update_function_configuration.assert_not_called()


def test_revert_config_restores_baseline_and_removes_injected_key(drift_script, capsys):
    module, lambda_client = drift_script
    _write_terraform_state(
        module,
        _terraform_document(
            module.LAMBDA_FUNCTION_NAME,
            {
                "memory_size": 256,
                "timeout": 45,
                "environment": [{"variables": {"BASE": BASELINE_SECRET}}],
            },
        ),
    )
    lambda_client.get_function_configuration.return_value = _live_configuration(
        memory_size=320,
        timeout=50,
        variables={
            "DRIFTWATCH_TEST_DRIFT": "injected-secret",
            "LIVE_ONLY": LIVE_SECRET,
        },
    )

    status = module.revert_lambda_config_drift()

    output = capsys.readouterr()
    assert status == 0
    lambda_client.update_function_configuration.assert_called_once_with(
        FunctionName=module.LAMBDA_FUNCTION_NAME,
        MemorySize=256,
        Timeout=45,
        Environment={"Variables": {"BASE": BASELINE_SECRET}},
    )
    assert BASELINE_SECRET not in output.out + output.err
    assert LIVE_SECRET not in output.out + output.err
    assert "injected-secret" not in output.out + output.err
    assert "DRIFTWATCH_TEST_DRIFT" in output.out
    assert "BASE" in output.out


def test_revert_config_with_empty_baseline_environment_clears_variables(
    drift_script,
    capsys,
):
    module, lambda_client = drift_script
    _write_terraform_state(module, _terraform_document(module.LAMBDA_FUNCTION_NAME))
    lambda_client.get_function_configuration.return_value = _live_configuration(
        variables={"DRIFTWATCH_TEST_DRIFT": "injected-secret", "KEEP": LIVE_SECRET}
    )

    status = module.revert_lambda_config_drift()

    output = capsys.readouterr()
    assert status == 0
    lambda_client.update_function_configuration.assert_called_once_with(
        FunctionName=module.LAMBDA_FUNCTION_NAME,
        MemorySize=128,
        Timeout=10,
        Environment={"Variables": {}},
    )
    assert LIVE_SECRET not in output.out + output.err
    assert "injected-secret" not in output.out + output.err


def test_revert_config_dry_run_does_not_update(drift_script, capsys):
    module, lambda_client = drift_script
    _write_terraform_state(
        module,
        _terraform_document(
            module.LAMBDA_FUNCTION_NAME,
            {"environment": [{"variables": {"BASE": BASELINE_SECRET}}]},
        ),
    )
    lambda_client.get_function_configuration.return_value = _live_configuration(
        variables={"KEEP": LIVE_SECRET}
    )

    status = module.main(["revert-lambda-config", "--dry-run"])

    output = capsys.readouterr()
    assert status == 0
    assert "128" in output.out and "10" in output.out
    assert "BASE" in output.out
    assert LIVE_SECRET not in output.out + output.err
    assert BASELINE_SECRET not in output.out + output.err
    lambda_client.update_function_configuration.assert_not_called()


@pytest.mark.parametrize("action", ["introduce", "revert"])
def test_in_progress_status_waits_before_configuration_update(
    drift_script,
    action,
    capsys,
):
    module, lambda_client = drift_script
    current = _live_configuration(variables={"KEEP": LIVE_SECRET})
    in_progress = {**current, "LastUpdateStatus": "InProgress"}
    lambda_client.get_function_configuration.side_effect = [in_progress, current]
    events = []
    waiter = Mock()
    waiter.wait.side_effect = lambda **kwargs: events.append("wait")
    lambda_client.get_waiter.side_effect = lambda name: (
        events.append("get_waiter") or waiter
    )
    lambda_client.get_function_configuration.side_effect = [
        events.append("read") or in_progress,
        events.append("read") or current,
    ]
    lambda_client.update_function_configuration.side_effect = (
        lambda **kwargs: events.append("update")
    )

    if action == "revert":
        _write_terraform_state(module, _terraform_document(module.LAMBDA_FUNCTION_NAME))
        status = module.revert_lambda_config_drift()
    else:
        status = module.introduce_lambda_config_drift()

    output = capsys.readouterr()
    assert status == 0
    assert events.index("wait") < events.index("update")
    assert lambda_client.update_function_configuration.call_count == 1
    assert waiter.wait.call_count == 2
    assert lambda_client.get_waiter.call_count == 2
    assert LIVE_SECRET not in output.out + output.err
    assert "injected" not in output.out + output.err
    assert all(
        call.kwargs["WaiterConfig"] == {"Delay": 2, "MaxAttempts": 60}
        for call in waiter.wait.call_args_list
    )


def test_existing_lambda_tag_commands_still_work(drift_script):
    module, lambda_client = drift_script
    lambda_client.get_function.return_value = {
        "Configuration": {"FunctionArn": "arn:aws:lambda:us-east-1:123:function:test"}
    }

    assert module.main(["introduce-lambda"]) == 0
    lambda_client.tag_resource.assert_called_once_with(
        Resource="arn:aws:lambda:us-east-1:123:function:test",
        Tags={"drift-test": "manual-change"},
    )

    lambda_client.reset_mock()
    lambda_client.get_function.return_value = {
        "Configuration": {"FunctionArn": "arn:aws:lambda:us-east-1:123:function:test"}
    }
    lambda_client.list_tags.return_value = {
        "Tags": {"drift-test": "manual-change", "Other": "value"}
    }
    _write_terraform_state(
        module,
        _terraform_document(
            module.LAMBDA_FUNCTION_NAME,
            {"tags": {"Name": "baseline"}},
        ),
    )

    assert module.main(["revert-lambda"]) == 0
    lambda_client.untag_resource.assert_called_once_with(
        Resource="arn:aws:lambda:us-east-1:123:function:test",
        TagKeys=["drift-test", "Other"],
    )
    lambda_client.tag_resource.assert_called_once_with(
        Resource="arn:aws:lambda:us-east-1:123:function:test",
        Tags={"Name": "baseline"},
    )

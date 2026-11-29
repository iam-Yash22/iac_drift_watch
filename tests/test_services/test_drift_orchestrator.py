import pytest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

import boto3
from pydantic import SecretStr
from app.models.scan import Scan

import app.crud.crud_resource as crud_resource_module
import app.models.account as account_model
import app.services.drift_orchestrator as orchestrator
import app.services.aws_client_factory as aws_client_factory


_EXTERNAL_LIVE_RESOURCE = {
    "resource_id": "external-r1",
    "resource_type": "ec2_instance",
    "resource_name": "manually-created",
    "region": "us-east-1",
}
_EXTERNAL_DRIFT = {
    "resource_id": "external-r1",
    "resource_type": "ec2_instance",
    "is_drifted": True,
    "severity": "critical",
    "is_known_exception": False,
    "summary": "Manually introduced resource: exists in AWS but has no Terraform baseline.",
    "diffs": {"resource": {"desired": None, "actual": _EXTERNAL_LIVE_RESOURCE}},
}
_MATCHED_NONDRIFTED = {
    "resource_id": "matched-r1",
    "resource_type": "ec2_instance",
    "is_drifted": False,
    "severity": "none",
    "is_known_exception": False,
    "summary": "No drift detected.",
    "diffs": {"tags": {"desired": {}, "actual": {}}},
}


def _matched_nondrifted(resource_id="matched-r1"):
    return {
        **_MATCHED_NONDRIFTED,
        "resource_id": resource_id,
    }


def _external_drift(resource_id):
    return {
        **_EXTERNAL_DRIFT,
        "resource_id": resource_id,
        "diffs": {
            "resource": {
                "desired": None,
                "actual": {**_EXTERNAL_LIVE_RESOURCE, "resource_id": resource_id},
            },
        },
    }


def _configure_external_alert_scan(monkeypatch, account, baseline_resources, comparisons):
    monkeypatch.setattr(
        orchestrator.crud_account,
        "get_by_id",
        mock.AsyncMock(return_value=account),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator,
        "_load_terraform_reference",
        mock.Mock(return_value=baseline_resources),
    )
    monkeypatch.setattr(
        orchestrator.terraform_parser,
        "normalize_resources",
        mock.Mock(return_value=[]),
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(
            return_value={"ec2": mock.Mock(), "s3": None, "iam": None, "rds": None}
        ),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_ec2_instances",
        mock.AsyncMock(return_value=[_EXTERNAL_LIVE_RESOURCE]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_security_groups",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_parser,
        "normalize_live_resources",
        mock.AsyncMock(return_value=[_EXTERNAL_LIVE_RESOURCE]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.drift_engine,
        "compare_resources",
        mock.AsyncMock(return_value=comparisons),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.crud_resource, "upsert_many", mock.AsyncMock(), raising=False)
    monkeypatch.setattr(orchestrator.crud_drift, "create", mock.AsyncMock(), raising=False)
    monkeypatch.setattr(orchestrator.events, "publish", mock.Mock(), raising=False)


@pytest.mark.asyncio
async def test_orchestrator_calls_crud_and_publishes_event(db_session, monkeypatch):
    mock_account = mock.Mock()
    monkeypatch.setattr(
        orchestrator.crud_account,
        "get_by_id",
        mock.AsyncMock(return_value=mock_account),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": mock.Mock(), "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_ec2_instances",
        mock.AsyncMock(return_value=[{"id": "i-1"}]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_security_groups",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_parser,
        "normalize_live_resources",
        mock.AsyncMock(return_value=[{"id": "r1"}]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.drift_engine,
        "compare_resources",
        mock.AsyncMock(
            return_value=[{
                "resource_id": "r1",
                "resource_type": "ec2_instance",
                "is_drifted": True,
                "diffs": {"resource": {"desired": {"id": "r1"}, "actual": {"id": "r1"}}},
            }]
        ),
        raising=False,
    )

    mock_upsert = mock.AsyncMock()
    mock_create = mock.AsyncMock()
    mock_publish = mock.Mock()
    monkeypatch.setattr(orchestrator.crud_resource, "upsert_many", mock_upsert, raising=False)
    monkeypatch.setattr(orchestrator.crud_drift, "create", mock_create, raising=False)
    monkeypatch.setattr(orchestrator.events, "publish", mock_publish, raising=False)

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="crud and publish account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()

    result = await orchestrator.orchestrate_account_scan("123", db=db_session)

    mock_upsert.assert_awaited_once()
    mock_create.assert_awaited_once()
    mock_publish.assert_called_once()
    assert result == {
        "account_id": "123",
        "comparison": [{
            "resource_id": "r1",
            "resource_type": "ec2_instance",
            "is_drifted": True,
            "diffs": {"resource": {"desired": {"id": "r1"}, "actual": {"id": "r1"}}},
        }],
    }


@pytest.mark.asyncio
async def test_orchestrator_sends_unmatched_warning_even_while_user_active(
    db_session,
    monkeypatch,
):
    from app.models.external_resource_alert import ExternalResourceAlert
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="unmatched resource account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [_EXTERNAL_DRIFT, _MATCHED_NONDRIFTED],
    )
    send_warning = mock.Mock()
    active_user_check = mock.Mock(return_value=True)
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )
    monkeypatch.setattr(
        scheduled_drift_email,
        "has_active_users",
        active_user_check,
    )

    result = await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    send_warning.assert_called_once()
    active_user_check.assert_not_called()
    assert result["comparison"] == [_MATCHED_NONDRIFTED]
    incident = db_session.query(ExternalResourceAlert).one()
    assert incident.last_emailed_at is not None


@pytest.mark.asyncio
async def test_orchestrator_respects_external_warning_cooldown(db_session, monkeypatch):
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="external resource cooldown account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    baseline = [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}]
    _configure_external_alert_scan(
        monkeypatch,
        account,
        baseline,
        [_EXTERNAL_DRIFT, _MATCHED_NONDRIFTED],
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )
    clock = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    original_select_due = orchestrator.ext_alerts.select_due

    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0]

    def select_due(db, account_id, items):
        return original_select_due(db, account_id, items, now=clock[0])

    monkeypatch.setattr(orchestrator, "datetime", FrozenDateTime)
    monkeypatch.setattr(orchestrator.ext_alerts, "select_due", select_due)
    monkeypatch.setattr(
        orchestrator.ext_alerts,
        "settings",
        SimpleNamespace(drift_email_interval_minutes=15),
    )

    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    clock[0] += timedelta(minutes=5)
    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    send_warning.assert_called_once()

    clock[0] += timedelta(minutes=11)
    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    assert send_warning.call_count == 2


@pytest.mark.asyncio
async def test_orchestrator_does_not_warn_for_known_defaults_or_empty_baseline(
    db_session,
    monkeypatch,
):
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="external resource exception account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    known_default = {
        **_EXTERNAL_DRIFT,
        "severity": "info",
        "is_known_exception": True,
    }
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [known_default],
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )
    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    send_warning.assert_not_called()

    _configure_external_alert_scan(
        monkeypatch,
        account,
        [],
        [_EXTERNAL_DRIFT],
    )
    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    send_warning.assert_not_called()


@pytest.mark.asyncio
async def test_external_warning_email_failure_does_not_fail_scan_or_mark_sent(
    db_session,
    monkeypatch,
):
    from app.models.external_resource_alert import ExternalResourceAlert
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="external resource email failure account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [_EXTERNAL_DRIFT, _MATCHED_NONDRIFTED],
    )
    send_warning = mock.Mock(side_effect=RuntimeError("SMTP failed"))
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    result = await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    assert result["comparison"] == [_MATCHED_NONDRIFTED]
    incident = db_session.query(ExternalResourceAlert).one()
    assert incident.last_emailed_at is None


@pytest.mark.asyncio
async def test_orchestrator_skips_unmatched_live_resources(db_session, monkeypatch):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="unmatched resource account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    monkeypatch.setattr(orchestrator.crud_account, "get_by_id", mock.AsyncMock(return_value=account), raising=False)
    monkeypatch.setattr(
        orchestrator,
        "_load_terraform_reference",
        mock.Mock(return_value=[{"resource_id": "r1", "resource_type": "ec2_instance"}]),
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": mock.Mock(), "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.aws_resource_fetchers, "fetch_ec2_instances", mock.AsyncMock(return_value=[{"id": "r1", "resource_type": "ec2_instance"}]), raising=False)
    monkeypatch.setattr(orchestrator.aws_resource_fetchers, "fetch_security_groups", mock.AsyncMock(return_value=[]), raising=False)
    monkeypatch.setattr(orchestrator.aws_parser, "normalize_live_resources", mock.AsyncMock(return_value=[{"resource_id": "r1", "resource_type": "ec2_instance"}]), raising=False)
    monkeypatch.setattr(
        orchestrator.drift_engine,
        "compare_resources",
        mock.AsyncMock(return_value=[{"resource_id": "r1", "resource_type": "ec2_instance", "is_drifted": True, "diffs": {"resource": {"desired": None, "actual": {"id": "r1"}}}}]),
        raising=False,
    )
    mock_upsert = mock.AsyncMock()
    mock_create = mock.AsyncMock()
    mock_publish = mock.Mock()
    monkeypatch.setattr(orchestrator.crud_resource, "upsert_many", mock_upsert, raising=False)
    monkeypatch.setattr(orchestrator.crud_drift, "create", mock_create, raising=False)
    monkeypatch.setattr(orchestrator.events, "publish", mock_publish, raising=False)

    result = await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    mock_upsert.assert_awaited_once()
    mock_create.assert_awaited_once()
    assert mock_create.await_args.kwargs["obj_in"]["comparison"] == []
    mock_publish.assert_not_called()
    assert result["comparison"] == []


@pytest.mark.asyncio
async def test_orchestrator_detects_baselined_ec2_missing_after_successful_fetch(db_session, monkeypatch):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="missing live resource account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    resource = orchestrator.crud_resource.crud_resource.model(
        account_id=account.id,
        resource_id="r1",
        resource_type="ec2_instance",
        region="us-east-1",
    )
    db_session.add(resource)
    db_session.commit()
    db_session.refresh(resource)

    baseline = orchestrator.drift_engine.NormalizedResource(
        resource_id="r1",
        resource_type="ec2_instance",
        properties={"instance_type": "t3.micro"},
    )
    monkeypatch.setattr(orchestrator.crud_account, "get_by_id", mock.AsyncMock(return_value=account), raising=False)
    monkeypatch.setattr(orchestrator, "_load_terraform_reference", mock.Mock(return_value=[baseline]))
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": mock.Mock(), "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_ec2_instances",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_security_groups",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.aws_parser, "normalize_live_resources", mock.AsyncMock(return_value=[]), raising=False)
    publish = mock.Mock()
    monkeypatch.setattr(orchestrator.events, "publish", publish, raising=False)

    result = await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    drift_record = (
        db_session.query(orchestrator.crud_drift.crud_drift.model)
        .filter(orchestrator.crud_drift.crud_drift.model.tracked_resource_id == resource.id)
        .one()
    )
    assert drift_record.reconciled is False
    assert result["comparison"][0].resource_id == "r1"
    assert result["comparison"][0].is_drifted is True
    publish.assert_called_once_with(
        "DriftDetectedEvent",
        {"account_id": account.id, "comparison": result["comparison"]},
    )


@pytest.mark.asyncio
async def test_orchestrator_does_not_mark_unfetched_aws_vpc_as_missing(db_session, monkeypatch):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="unfetched vpc account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    baseline = orchestrator.drift_engine.NormalizedResource(
        resource_id="vpc-1",
        resource_type="aws_vpc",
        properties={"resource_id": "vpc-1"},
    )
    monkeypatch.setattr(orchestrator.crud_account, "get_by_id", mock.AsyncMock(return_value=account), raising=False)
    monkeypatch.setattr(orchestrator, "_load_terraform_reference", mock.Mock(return_value=[baseline]))
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": None, "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.aws_parser, "normalize_live_resources", mock.AsyncMock(return_value=[]), raising=False)
    publish = mock.Mock()
    monkeypatch.setattr(orchestrator.events, "publish", publish, raising=False)

    result = await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    assert result["comparison"] == []
    assert db_session.query(orchestrator.crud_drift.crud_drift.model).count() == 0
    publish.assert_not_called()


@pytest.mark.asyncio
async def test_orchestrator_does_not_mark_ec2_missing_when_fetch_fails(db_session, monkeypatch):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="failed ec2 fetch account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    baseline = orchestrator.drift_engine.NormalizedResource(
        resource_id="r1",
        resource_type="ec2_instance",
        properties={"resource_id": "r1"},
    )
    monkeypatch.setattr(orchestrator.crud_account, "get_by_id", mock.AsyncMock(return_value=account), raising=False)
    monkeypatch.setattr(orchestrator, "_load_terraform_reference", mock.Mock(return_value=[baseline]))
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": mock.Mock(), "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_ec2_instances",
        mock.AsyncMock(side_effect=RuntimeError("EC2 fetch failed")),
        raising=False,
    )
    publish = mock.Mock()
    monkeypatch.setattr(orchestrator.events, "publish", publish, raising=False)

    with pytest.raises(orchestrator.exceptions.ServiceError, match="Failed to fetch live resources"):
        await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    assert db_session.query(orchestrator.crud_drift.crud_drift.model).count() == 0
    publish.assert_not_called()


def test_state_baseline_skips_data_and_unmanaged_resources():
    for mode in ("data", "unmanaged"):
        assert orchestrator._state_resource_to_baseline(
            {
                "mode": mode,
                "type": "aws_instance",
                "name": "not-managed",
                "instances": [{"attributes": {"id": "i-1", "name": "not-managed"}}],
            }
        ) is None


@pytest.mark.asyncio
async def test_orchestrator_alerts_only_on_drift_transition_and_reconciles(db_session, monkeypatch):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="Alert transition account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    monkeypatch.setattr(orchestrator.crud_account, "get_by_id", mock.AsyncMock(return_value=account), raising=False)
    monkeypatch.setattr(
        orchestrator,
        "_load_terraform_reference",
        mock.Mock(return_value=[{"resource_id": "r1", "resource_type": "ec2_instance"}]),
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": mock.Mock(), "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_ec2_instances",
        mock.AsyncMock(return_value=[{"id": "r1", "resource_type": "ec2_instance"}]),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.aws_resource_fetchers, "fetch_security_groups", mock.AsyncMock(return_value=[]), raising=False)
    monkeypatch.setattr(
        orchestrator.aws_parser,
        "normalize_live_resources",
        mock.AsyncMock(return_value=[{"resource_id": "r1", "resource_type": "ec2_instance"}]),
        raising=False,
    )
    resource = orchestrator.crud_resource.crud_resource.model(
        account_id=account.id,
        resource_id="r1",
        resource_type="ec2_instance",
        region="us-east-1",
    )
    db_session.add(resource)
    db_session.commit()
    db_session.refresh(resource)

    comparison = [{
        "resource_id": "r1",
        "resource_type": "ec2_instance",
        "is_drifted": True,
        "diffs": {"resource": {"desired": {"id": "r1"}, "actual": {"id": "r1", "changed": True}}},
    }]
    compare = mock.AsyncMock(side_effect=[comparison, comparison, [{**comparison[0], "is_drifted": False, "diffs": {"resource": {"desired": {"id": "r1"}, "actual": {"id": "r1"}}}}]])
    monkeypatch.setattr(orchestrator.drift_engine, "compare_resources", compare, raising=False)
    monkeypatch.setattr(orchestrator.events, "publish", mock.Mock(), raising=False)

    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)

    assert compare.await_count == 3
    assert (
        db_session.query(orchestrator.Alert)
        .filter(orchestrator.Alert.resource_id == "r1")
        .count()
        == 1
    )
    latest_record = (
        db_session.query(orchestrator.crud_drift.crud_drift.model)
        .filter(orchestrator.crud_drift.crud_drift.model.tracked_resource_id == resource.id)
        .order_by(orchestrator.crud_drift.crud_drift.model.id.desc())
        .first()
    )
    assert latest_record is not None
    assert latest_record.reconciled is True


@pytest.mark.asyncio
async def test_skipped_resource_reconciles_old_drift_and_is_excluded_from_scheduled_digest(db_session, monkeypatch):
    import asyncio

    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="scheduled reconcile account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    desired = orchestrator.drift_engine.NormalizedResource(
        resource_id="r1",
        resource_type="ec2_instance",
        tags={"environment": "desired"},
    )
    live = orchestrator.drift_engine.NormalizedResource(
        resource_id="r1",
        resource_type="ec2_instance",
        tags={"environment": "live"},
    )
    baseline_calls = iter(([desired], []))
    monkeypatch.setattr(orchestrator.crud_account, "get_by_id", mock.AsyncMock(return_value=account), raising=False)
    monkeypatch.setattr(
        orchestrator,
        "_load_terraform_reference",
        mock.Mock(side_effect=lambda *args: next(baseline_calls)),
    )
    monkeypatch.setattr(orchestrator.terraform_parser, "normalize_resources", mock.Mock(return_value=[]))
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": None, "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.aws_parser, "normalize_live_resources", mock.AsyncMock(return_value=[live]), raising=False)

    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session)
    tracked_resource = (
        db_session.query(orchestrator.crud_resource.crud_resource.model)
        .filter(
            orchestrator.crud_resource.crud_resource.model.account_id == account.id,
            orchestrator.crud_resource.crud_resource.model.resource_id == "r1",
        )
        .one()
    )
    old_drift = (
        db_session.query(orchestrator.crud_drift.crud_drift.model)
        .filter(orchestrator.crud_drift.crud_drift.model.tracked_resource_id == tracked_resource.id)
        .one()
    )
    assert old_drift.reconciled is False
    old_drift_id = old_drift.id

    monkeypatch.setattr(scheduled_drift_email, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(
        scheduled_drift_email,
        "orchestrate_account_scan",
        lambda account_id, **kwargs: orchestrator.orchestrate_account_scan(
            account_id,
            db=db_session,
            scan_id=kwargs["scan_id"],
        ),
    )
    monkeypatch.setattr(scheduled_drift_email, "has_active_users", lambda: False)
    send_digest = mock.Mock()
    monkeypatch.setattr(scheduled_drift_email, "_send_drift_email", send_digest)

    await asyncio.to_thread(scheduled_drift_email._scan_accounts_and_email)

    reconciled_record = (
        db_session.query(orchestrator.crud_drift.crud_drift.model)
        .filter(orchestrator.crud_drift.crud_drift.model.id == old_drift_id)
        .one()
    )
    assert reconciled_record.reconciled is True
    send_digest.assert_not_called()


@pytest.mark.asyncio
async def test_orchestrator_with_no_drift_does_not_publish_event(db_session, monkeypatch):
    mock_account = mock.Mock()
    monkeypatch.setattr(
        orchestrator.crud_account,
        "get_by_id",
        mock.AsyncMock(return_value=mock_account),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": None, "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_parser,
        "normalize_live_resources",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.drift_engine,
        "compare_resources",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )

    mock_publish = mock.Mock()
    monkeypatch.setattr(orchestrator.crud_resource, "upsert_many", mock.AsyncMock(), raising=False)
    monkeypatch.setattr(orchestrator.crud_drift, "create", mock.AsyncMock(), raising=False)
    monkeypatch.setattr(orchestrator.events, "publish", mock_publish, raising=False)

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="no drift publish account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()

    await orchestrator.orchestrate_account_scan("123", db=db_session)

    mock_publish.assert_not_called()


@pytest.mark.asyncio
async def test_orchestrator_persists_scan_result(db_session, monkeypatch):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="Scan result account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    monkeypatch.setattr(
        orchestrator.crud_account,
        "get_by_id",
        mock.AsyncMock(return_value=account),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": None, "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.aws_parser, "normalize_live_resources", mock.AsyncMock(return_value=[]), raising=False)
    monkeypatch.setattr(
        orchestrator.drift_engine,
        "compare_resources",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.crud_resource, "upsert_many", mock.AsyncMock(), raising=False)
    monkeypatch.setattr(orchestrator.crud_drift, "create", mock.AsyncMock(), raising=False)

    await orchestrator.orchestrate_account_scan(str(account.id), db=db_session, scan_id=scan.id)

    db_session.refresh(scan)
    assert scan.status == "completed"
    assert scan.result["summary"]["total_resources"] == 0
    assert scan.result["drifts"] == []


@pytest.mark.asyncio
async def test_external_resource_is_in_scan_result_without_drift_or_alert_records(
    db_session,
    monkeypatch,
):
    from app.models.alert import Alert
    from app.models.drift import DriftRecord
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="external resource report account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [_EXTERNAL_DRIFT, _MATCHED_NONDRIFTED],
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    result = await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    external_drift = next(
        drift for drift in scan.result["drifts"]
        if drift.get("classification") == "externally_introduced"
    )
    assert external_drift["severity"] == "critical"
    assert external_drift["classification"] == "externally_introduced"
    assert external_drift["summary"] == (
        "Externally introduced resource: exists in AWS but has no Terraform baseline."
    )
    assert scan.result["summary"]["drifted_resources"] == 1
    assert scan.result["summary"]["severity_breakdown"] == {"critical": 1, "none": 1}
    assert result["comparison"] == [_MATCHED_NONDRIFTED]
    assert db_session.query(Alert).filter(Alert.account_id == account.id).count() == 0
    assert db_session.query(DriftRecord).count() == 0
    send_warning.assert_called_once()


@pytest.mark.asyncio
async def test_scan_result_excludes_known_defaults_and_empty_baseline(
    db_session,
    monkeypatch,
    caplog,
):
    caplog.set_level("INFO")
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="external resource scan guard account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    known_default_scan = Scan(account_id=account.id, status="queued")
    db_session.add(known_default_scan)
    db_session.commit()
    db_session.refresh(known_default_scan)

    known_default = {
        **_EXTERNAL_DRIFT,
        "severity": "info",
        "is_known_exception": True,
    }
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [known_default],
    )
    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=known_default_scan.id,
    )
    db_session.refresh(known_default_scan)
    assert known_default_scan.result["drifts"] == []

    empty_baseline_account = account_model.AwsAccount(
        account_id="444455556666",
        name="empty baseline account",
        role_arn="arn:aws:iam::444455556666:role/DriftWatch",
        is_active=True,
    )
    db_session.add(empty_baseline_account)
    db_session.commit()
    db_session.refresh(empty_baseline_account)
    empty_baseline_scan = Scan(account_id=empty_baseline_account.id, status="queued")
    db_session.add(empty_baseline_scan)
    db_session.commit()
    db_session.refresh(empty_baseline_scan)

    _configure_external_alert_scan(
        monkeypatch,
        empty_baseline_account,
        [],
        [_EXTERNAL_DRIFT],
    )
    await orchestrator.orchestrate_account_scan(
        str(empty_baseline_account.id),
        db=db_session,
        scan_id=empty_baseline_scan.id,
    )
    db_session.refresh(empty_baseline_scan)
    assert empty_baseline_scan.result["drifts"] == []
    assert "external resources ignored reason=no_baseline matched=0 external=1" in caplog.text


@pytest.mark.asyncio
async def test_real_scan_with_no_matches_suppresses_external_reporting_and_email(
    db_session,
    monkeypatch,
    caplog,
):
    from app.models.external_resource_alert import ExternalResourceAlert
    from app.services import scheduled_drift_email

    caplog.set_level("INFO")
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="unmatched baseline account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    missing_live = [
        {
            "resource_id": f"missing-{index}",
            "resource_type": "ec2_instance",
            "is_drifted": True,
            "severity": "critical",
            "diffs": {"resource": {"desired": {"id": f"missing-{index}"}, "actual": None}},
            "summary": "Resource exists in desired state but is missing from live state.",
        }
        for index in range(2)
    ]
    external = [_external_drift(f"external-{index}") for index in range(7)]
    all_items = missing_live + external
    external_items = [item for item in all_items if orchestrator.ext_alerts.is_external_resource(item)]
    assert orchestrator.ext_alerts.baseline_is_credible(all_items, external_items, 0.5) is False

    existing_row = ExternalResourceAlert(
        account_id=account.id,
        resource_id="external-0",
        resource_type="ec2_instance",
        first_seen_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        last_emailed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    db_session.add(existing_row)
    db_session.commit()
    before = [
        (row.resource_id, row.first_seen_at, row.last_emailed_at, row.resolved_at)
        for row in db_session.query(ExternalResourceAlert).filter(
            ExternalResourceAlert.account_id == account.id
        ).all()
    ]

    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "placeholder-1", "resource_type": "ec2_instance"}],
        all_items,
    )
    select_due = mock.Mock(side_effect=AssertionError("select_due must not run"))
    monkeypatch.setattr(orchestrator.ext_alerts, "select_due", select_due)
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    after = [
        (row.resource_id, row.first_seen_at, row.last_emailed_at, row.resolved_at)
        for row in db_session.query(ExternalResourceAlert).filter(
            ExternalResourceAlert.account_id == account.id
        ).all()
    ]
    assert not any(
        item.get("classification") == "externally_introduced"
        for item in scan.result["drifts"]
    )
    assert scan.result["summary"]["drifted_resources"] == 2
    assert send_warning.call_count == 0
    select_due.assert_not_called()
    assert after == before
    assert "external resources ignored reason=low_match_ratio matched=0 external=7" in caplog.text


@pytest.mark.asyncio
async def test_only_unmatched_live_items_create_no_external_rows_or_warnings(
    db_session,
    monkeypatch,
):
    from app.models.external_resource_alert import ExternalResourceAlert
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="only unmatched live account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    external = [_external_drift("unmatched-only")]
    assert orchestrator.ext_alerts.baseline_is_credible(external, external, 0.5) is False
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "placeholder-r1", "resource_type": "ec2_instance"}],
        external,
    )
    select_due = mock.Mock(side_effect=AssertionError("select_due must not run"))
    monkeypatch.setattr(orchestrator.ext_alerts, "select_due", select_due)
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    assert not any(
        item.get("classification") == "externally_introduced"
        for item in scan.result["drifts"]
    )
    send_warning.assert_not_called()
    select_due.assert_not_called()
    assert db_session.query(ExternalResourceAlert).filter(
        ExternalResourceAlert.account_id == account.id
    ).count() == 0


@pytest.mark.asyncio
async def test_one_external_one_match_is_credible_at_threshold(
    db_session,
    monkeypatch,
):
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="threshold baseline account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    external = _external_drift("external-threshold")
    matched = _matched_nondrifted()
    all_items = [external, matched]
    assert orchestrator.ext_alerts.baseline_is_credible(all_items, [external], 0.5) is True
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        all_items,
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    assert any(item.get("classification") == "externally_introduced" for item in scan.result["drifts"])
    send_warning.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(("external_count", "active"), [(3, False), (1, True)])
async def test_external_match_ratio_boundary_gates_email_and_scan_entry(
    db_session,
    monkeypatch,
    external_count,
    active,
):
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="ratio boundary account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    external = [_external_drift(f"ratio-external-{index}") for index in range(external_count)]
    all_items = [_matched_nondrifted(), *external]
    assert orchestrator.ext_alerts.baseline_is_credible(
        all_items,
        external,
        0.5,
    ) is active
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        all_items,
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    has_external_entry = any(
        item.get("classification") == "externally_introduced"
        for item in scan.result["drifts"]
    )
    assert has_external_entry is active
    assert send_warning.call_count == (1 if active else 0)


@pytest.mark.asyncio
async def test_disabled_external_alerts_do_not_call_select_due_or_create_rows(
    db_session,
    monkeypatch,
    caplog,
):
    from app.models.external_resource_alert import ExternalResourceAlert
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="disabled external alert account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    monkeypatch.setattr(
        orchestrator,
        "settings",
        SimpleNamespace(
            external_resource_alerts_enabled=False,
            external_resource_min_match_ratio=0.5,
        ),
    )
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [_EXTERNAL_DRIFT, _MATCHED_NONDRIFTED],
    )
    select_due = mock.Mock(side_effect=AssertionError("select_due must not run"))
    monkeypatch.setattr(orchestrator.ext_alerts, "select_due", select_due)
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    assert not any(
        item.get("classification") == "externally_introduced"
        for item in scan.result["drifts"]
    )
    send_warning.assert_not_called()
    select_due.assert_not_called()
    assert db_session.query(ExternalResourceAlert).filter(
        ExternalResourceAlert.account_id == account.id
    ).count() == 0
    assert "external resources ignored reason=disabled matched=1 external=1" in caplog.text


@pytest.mark.asyncio
async def test_credible_scan_with_no_external_resources_resolves_disappeared_incident(
    db_session,
    monkeypatch,
):
    from app.models.external_resource_alert import ExternalResourceAlert
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="resolve disappeared external resource",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    row = ExternalResourceAlert(
        account_id=account.id,
        resource_id="disappeared-r1",
        resource_type="ec2_instance",
        first_seen_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    db_session.add(row)
    db_session.commit()
    db_session.refresh(scan)
    db_session.refresh(row)

    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        [_matched_nondrifted()],
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(row)
    assert row.resolved_at is not None
    send_warning.assert_not_called()


@pytest.mark.asyncio
async def test_one_external_four_matches_and_missing_live_items_is_credible(
    db_session,
    monkeypatch,
):
    from app.services import scheduled_drift_email

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="credible real scan account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    db_session.add(scan)
    db_session.commit()
    db_session.refresh(scan)

    external = _external_drift("real-external")
    matched = [_matched_nondrifted(f"matched-{index}") for index in range(4)]
    missing_live = [
        {
            "resource_id": f"missing-live-{index}",
            "resource_type": "ec2_instance",
            "is_drifted": True,
            "severity": "critical",
            "diffs": {
                "resource": {
                    "desired": {"id": f"missing-live-{index}"},
                    "actual": None,
                },
            },
            "summary": "Resource exists in desired state but is missing from live state.",
        }
        for index in range(2)
    ]
    all_items = [external, *matched, *missing_live]
    assert orchestrator.ext_alerts.baseline_is_credible(all_items, [external], 0.5) is True
    _configure_external_alert_scan(
        monkeypatch,
        account,
        [{"resource_id": "baseline-r1", "resource_type": "ec2_instance"}],
        all_items,
    )
    send_warning = mock.Mock()
    monkeypatch.setattr(
        scheduled_drift_email,
        "send_external_resource_warning",
        send_warning,
        raising=False,
    )

    await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    assert any(item.get("classification") == "externally_introduced" for item in scan.result["drifts"])
    send_warning.assert_called_once()


@pytest.mark.asyncio
async def test_disabling_external_alerts_preserves_ordinary_drift_and_event(
    db_session,
    monkeypatch,
):
    from app.models.alert import Alert
    from app.models.drift import DriftRecord

    account = account_model.AwsAccount(
        account_id="123456789012",
        name="ordinary drift behavior account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)
    scan = Scan(account_id=account.id, status="queued")
    tracked = orchestrator.crud_resource.crud_resource.model(
        account_id=account.id,
        resource_id="ordinary-r1",
        resource_type="ec2_instance",
        region="us-east-1",
    )
    db_session.add_all([scan, tracked])
    db_session.commit()
    db_session.refresh(scan)

    monkeypatch.setattr(
        orchestrator,
        "settings",
        SimpleNamespace(
            external_resource_alerts_enabled=False,
            external_resource_min_match_ratio=0.5,
        ),
    )
    monkeypatch.setattr(
        orchestrator.crud_account,
        "get_by_id",
        mock.AsyncMock(return_value=account),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator,
        "_load_terraform_reference",
        mock.Mock(return_value=[{"resource_id": "ordinary-r1", "resource_type": "ec2_instance"}]),
    )
    monkeypatch.setattr(
        orchestrator.aws_client_factory,
        "get_clients_for_account",
        mock.AsyncMock(return_value={"ec2": None, "s3": None, "iam": None, "rds": None}),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_ec2_instances",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_resource_fetchers,
        "fetch_security_groups",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    monkeypatch.setattr(
        orchestrator.aws_parser,
        "normalize_live_resources",
        mock.AsyncMock(return_value=[]),
        raising=False,
    )
    ordinary_drift = {
        "resource_id": "ordinary-r1",
        "resource_type": "ec2_instance",
        "is_drifted": True,
        "severity": "high",
        "is_known_exception": False,
        "diffs": {"resource": {"desired": {"id": "ordinary-r1"}, "actual": {"changed": True}}},
        "summary": "Ordinary field drift.",
    }
    monkeypatch.setattr(
        orchestrator.drift_engine,
        "compare_resources",
        mock.AsyncMock(return_value=[ordinary_drift]),
        raising=False,
    )
    monkeypatch.setattr(orchestrator.crud_resource, "upsert_many", mock.AsyncMock(), raising=False)
    publish = mock.Mock()
    monkeypatch.setattr(orchestrator.events, "publish", publish, raising=False)
    select_due = mock.Mock(side_effect=AssertionError("external select_due must not run"))
    monkeypatch.setattr(orchestrator.ext_alerts, "select_due", select_due)

    result = await orchestrator.orchestrate_account_scan(
        str(account.id),
        db=db_session,
        scan_id=scan.id,
    )

    db_session.refresh(scan)
    assert result["comparison"] == [ordinary_drift]
    assert db_session.query(DriftRecord).count() == 1
    alert = db_session.query(Alert).filter(Alert.resource_id == "ordinary-r1").one()
    assert alert.severity == "high"
    publish.assert_called_once_with(
        "DriftDetectedEvent",
        {"account_id": account.id, "comparison": [ordinary_drift]},
    )
    select_due.assert_not_called()
    assert not any(
        item.get("classification") == "externally_introduced"
        for item in scan.result["drifts"]
    )


def test_assume_role_uses_standard_aws_environment_fallback(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIASTANDARD123")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "standard-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "standard-session-token")
    monkeypatch.setattr(
        aws_client_factory.config,
        "settings",
        SimpleNamespace(
            cloud=SimpleNamespace(
                aws_access_key_id=None,
                aws_secret_access_key=None,
                aws_session_token=None,
                region="us-east-1",
            )
        ),
    )
    aws_client_factory._CREDENTIALS_CACHE.clear()

    fake_sts = mock.Mock()
    fake_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIAASSUMED123",
            "SecretAccessKey": "assumed-secret",
            "SessionToken": "assumed-token",
            "Expiration": __import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        }
    }
    fake_session = mock.Mock()
    fake_session.client.return_value = fake_sts
    fake_session_class = mock.Mock(return_value=fake_session)
    monkeypatch.setattr(boto3, "Session", fake_session_class)

    creds = aws_client_factory.assume_role("arn:aws:iam::123456789012:role/DriftWatch")

    assert creds["AccessKeyId"] == "ASIAASSUMED123"
    assert fake_session_class.call_args.kwargs["aws_access_key_id"] == "AKIASTANDARD123"
    assert fake_session_class.call_args.kwargs["aws_secret_access_key"] == "standard-secret"
    assert fake_session_class.call_args.kwargs["aws_session_token"] == "standard-session-token"
    fake_session.client.assert_called_once_with("sts")


def test_upsert_many_persists_live_resources_for_account(db_session):
    account = account_model.AwsAccount(
        account_id="123456789012",
        name="Live account",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    db_session.refresh(account)

    resources = [{
        "account_id": account.id,
        "resource_id": "i-abc123",
        "resource_type": "ec2_instance",
        "region": "us-east-1",
        "tags": {"env": "dev"},
        "configuration": {"instance_type": "t3.micro"},
    }]

    inserted = crud_resource_module.crud_resource.upsert_many(db_session, account_id=account.id, resources=resources)

    assert len(inserted) == 1
    assert inserted[0].account_id == account.id
    assert inserted[0].resource_id == "i-abc123"

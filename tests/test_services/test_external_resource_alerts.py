from datetime import datetime, timedelta, timezone
import types
from unittest.mock import Mock

import pytest

from app.models.account import AwsAccount
from app.models.external_resource_alert import ExternalResourceAlert
from app.services import external_resource_alerts as ext_alerts


def _account_id(db_session):
    account = AwsAccount(
        account_id="123456789012",
        name="external resource alert test",
        role_arn="arn:aws:iam::123456789012:role/DriftWatch",
        is_active=True,
    )
    db_session.add(account)
    db_session.commit()
    return account.id


def _item(severity="critical", **overrides):
    item = {
        "resource_id": "external-r1",
        "resource_type": "ec2_instance",
        "is_drifted": True,
        "is_known_exception": False,
        "severity": severity,
        "diffs": {"resource": {"desired": None, "actual": {"id": "external-r1"}}},
    }
    item.update(overrides)
    return item


def test_select_due_immediate_cooldown_resolution_and_reappearance(
    db_session,
    monkeypatch,
):
    monkeypatch.setattr(
        ext_alerts,
        "settings",
        types.SimpleNamespace(drift_email_interval_minutes=15),
    )
    account_id = _account_id(db_session)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    item = _item()

    due = ext_alerts.select_due(db_session, account_id, [item], now=start)
    assert len(due) == 1
    row = due[0][0]
    row.last_emailed_at = start
    db_session.commit()

    assert ext_alerts.select_due(
        db_session,
        account_id,
        [item],
        now=start + timedelta(minutes=5),
    ) == []
    due = ext_alerts.select_due(
        db_session,
        account_id,
        [item],
        now=start + timedelta(minutes=16),
    )
    assert len(due) == 1

    resolved_at = start + timedelta(minutes=17)
    assert ext_alerts.select_due(db_session, account_id, [], now=resolved_at) == []
    db_session.refresh(row)
    assert row.resolved_at.replace(tzinfo=timezone.utc) == resolved_at

    reappeared_at = start + timedelta(minutes=18)
    due = ext_alerts.select_due(
        db_session,
        account_id,
        [item],
        now=reappeared_at,
    )
    assert len(due) == 1
    db_session.refresh(row)
    assert row.first_seen_at.replace(tzinfo=timezone.utc) == reappeared_at
    assert row.last_emailed_at is None
    assert row.resolved_at is None
    assert db_session.query(ExternalResourceAlert).count() == 1


def test_select_due_accepts_naive_last_email_timestamp(db_session, monkeypatch):
    monkeypatch.setattr(
        ext_alerts,
        "settings",
        types.SimpleNamespace(drift_email_interval_minutes=15),
    )
    account_id = _account_id(db_session)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    row = ExternalResourceAlert(
        account_id=account_id,
        resource_id="external-r1",
        resource_type="ec2_instance",
        first_seen_at=start,
        last_emailed_at=start.replace(tzinfo=None),
    )
    db_session.add(row)
    db_session.commit()

    due = ext_alerts.select_due(
        db_session,
        account_id,
        [_item()],
        now=start + timedelta(minutes=5),
    )

    assert due == []


def test_select_due_does_not_commit_when_no_rows_or_items(db_session, monkeypatch):
    monkeypatch.setattr(
        ext_alerts,
        "settings",
        types.SimpleNamespace(drift_email_interval_minutes=15),
    )
    account_id = _account_id(db_session)
    commit = Mock()
    monkeypatch.setattr(db_session, "commit", commit)

    due = ext_alerts.select_due(
        db_session,
        account_id,
        [],
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )

    assert due == []
    commit.assert_not_called()


@pytest.mark.parametrize(
    "item",
    [
        _item(severity="info", is_known_exception=True),
        _item(severity="high"),
        _item(diffs={"resource": {"desired": None, "actual": None}}),
        _item(resource_id=None),
    ],
)
def test_is_external_resource_rejects_non_critical_or_known_exceptions(item):
    assert ext_alerts.is_external_resource(item) is False


def test_is_external_resource_accepts_critical_unmatched_item_with_enum_like_severity():
    item = _item(severity=types.SimpleNamespace(value="CRITICAL"))

    assert ext_alerts.is_external_resource(item) is True


def test_baseline_is_credible_without_external_items():
    assert ext_alerts.baseline_is_credible([], [], 0.5) is True


def test_baseline_is_not_credible_without_matched_items():
    assert ext_alerts.baseline_is_credible([_item()], [_item()], 0.5) is False


@pytest.mark.parametrize(
    ("matched_count", "external_count", "min_ratio", "expected"),
    [
        (1, 1, 0.5, True),
        (1, 3, 0.5, False),
        (1, 1, 0.50001, False),
        (1, 1, 0.0, True),
        (1, 1, 1.0, False),
    ],
)
def test_baseline_is_credible_ratio_edges(matched_count, external_count, min_ratio, expected):
    matched = [
        {"resource_id": f"matched-{index}", "diffs": {"tags": {}}}
        for index in range(matched_count)
    ]
    external = [_item(resource_id=f"external-{index}") for index in range(external_count)]

    assert ext_alerts.baseline_is_credible(
        matched + external,
        external,
        min_ratio,
    ) is expected


def test_known_defaults_are_not_external_or_counted_as_matched():
    external = _item()
    known_default = _item(
        resource_id="default-r1",
        severity="info",
        is_known_exception=True,
    )
    matched = {"resource_id": "matched-r1", "diffs": {"tags": {}}}

    assert ext_alerts.is_external_resource(known_default) is False
    assert ext_alerts.baseline_is_credible(
        [matched, known_default, external],
        [external],
        0.5,
    ) is True

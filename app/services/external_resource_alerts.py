from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.external_resource_alert import ExternalResourceAlert as Row

_COOLDOWN_GRACE_SECONDS = 30


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _severity_value(value: Any) -> str:
    return str(getattr(value, "value", value)).lower()


def is_external_resource(item: dict[str, Any]) -> bool:
    """Unmatched live resource, critical, not a known AWS default."""
    res = (item.get("diffs") or {}).get("resource") or {}
    return bool(
        item.get("is_drifted", True)
        and not item.get("is_known_exception", False)
        and _severity_value(item.get("severity")) == "critical"
        and "desired" in res
        and res["desired"] is None
        and res.get("actual") is not None
        and item.get("resource_id") is not None
    )


def baseline_is_credible(
    items: list[dict[str, Any]],
    external_items: list[dict[str, Any]],
    min_ratio: float,
) -> bool:
    if not external_items:
        return True
    matched = sum(1 for item in items if "resource" not in (item.get("diffs") or {}))
    return matched > 0 and matched / (matched + len(external_items)) >= min_ratio


def select_due(
    db: Session,
    account_id: int,
    items: list[dict[str, Any]],
    now: datetime | None = None,
) -> list[tuple[Row, dict[str, Any]]]:
    """Update incident rows and return [(row, item)] that are due an email."""
    now = now or datetime.now(timezone.utc)
    cooldown = timedelta(
        minutes=settings.drift_email_interval_minutes,
        seconds=-_COOLDOWN_GRACE_SECONDS,
    )
    seen = {str(i["resource_id"]) for i in items}
    changed = False

    rows = {r.resource_id: r for r in db.query(Row).filter(Row.account_id == account_id).all()}
    for rid, row in rows.items():
        if rid not in seen and row.resolved_at is None:
            row.resolved_at = now
            changed = True

    due: list[tuple[Row, dict[str, Any]]] = []
    for item in items:
        rid = str(item["resource_id"])
        row = rows.get(rid)
        if row is None:
            row = Row(
                account_id=account_id,
                resource_id=rid,
                resource_type=str(item.get("resource_type", "unknown")),
                first_seen_at=now,
            )
            db.add(row)
            changed = True
        elif row.resolved_at is not None:
            row.resolved_at = None
            row.first_seen_at = now
            row.last_emailed_at = None
            changed = True
        last = _aware(row.last_emailed_at)
        if last is None or now - last >= cooldown:
            due.append((row, item))
    if changed:
        db.commit()
    return due

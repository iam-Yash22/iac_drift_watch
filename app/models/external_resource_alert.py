from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, UniqueConstraint

from app.models.base import Base


class ExternalResourceAlert(Base):
    __tablename__ = "external_resource_alerts"
    __table_args__ = (
        UniqueConstraint(
            "account_id",
            "resource_id",
            name="uq_ext_alert_account_resource",
        ),
    )

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("aws_accounts.id"), nullable=False, index=True)
    resource_id = Column(String(255), nullable=False)
    resource_type = Column(String(255), nullable=False)
    first_seen_at = Column(DateTime(timezone=True), nullable=False)
    last_emailed_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

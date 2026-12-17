from datetime import datetime, timezone

from sqlalchemy import JSON, CheckConstraint, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db import Base


def now():
    return datetime.now(timezone.utc)


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    repo: Mapped[str] = mapped_column(String(200), index=True)
    sha: Mapped[str] = mapped_column(String(40), index=True)
    message: Mapped[str] = mapped_column(Text, default="")
    risk_level: Mapped[str] = mapped_column(String(10))
    model_version: Mapped[str | None] = mapped_column(String(100))
    threshold: Mapped[float | None] = mapped_column(Float)
    semgrep_errors: Mapped[int] = mapped_column(Integer, default=0)
    timings: Mapped[dict] = mapped_column(JSON, default=dict)
    files: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)

    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", order_by="Alert.id"
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), index=True)
    alert_id: Mapped[str] = mapped_column(String(20))
    rule_id: Mapped[str] = mapped_column(String(300), index=True)
    file: Mapped[str] = mapped_column(String(500))
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    severity: Mapped[str] = mapped_column(String(10))
    message: Mapped[str] = mapped_column(Text, default="")
    language: Mapped[str] = mapped_column(String(20))
    cwe: Mapped[list | str | None] = mapped_column(JSON)
    label: Mapped[str] = mapped_column(String(2))
    confidence: Mapped[float] = mapped_column(Float)

    analysis: Mapped[Analysis] = relationship(back_populates="alerts")
    feedback: Mapped["Feedback | None"] = relationship(
        back_populates="alert", cascade="all, delete-orphan", uselist=False
    )

    __table_args__ = (UniqueConstraint("analysis_id", "alert_id", name="uq_alerts_analysis_alert"),)


class Feedback(Base):
    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), unique=True)
    verdict: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)

    alert: Mapped[Alert] = relationship(back_populates="feedback")

    __table_args__ = (
        CheckConstraint("verdict IN ('false_alarm', 'correct')", name="ck_feedback_verdict"),
    )
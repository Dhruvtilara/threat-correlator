"""
backend/app/models/security_tables.py

SQLAlchemy models for Feedback, ModelVersion, and IncidentFingerprint.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, Float, Integer, String, Text, DateTime

from backend.app.models.tables import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Feedback(Base):
    """Analyst feedback labels applied to incidents or individual events."""
    __tablename__ = "feedback"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String, index=True, nullable=True)     # INC-XXXX
    event_id = Column(Integer, index=True, nullable=True)
    label = Column(String, nullable=False)                      # see FEEDBACK_LABELS
    new_class = Column(String, nullable=True)                   # when label == reclassify
    analyst = Column(String, nullable=False, default="demo")
    note = Column(Text, nullable=True)
    ts = Column(DateTime(timezone=True), default=_utcnow)
    original_prediction = Column(String, nullable=True)
    # Set once a promoted model has trained on this label, so retraining is
    # idempotent and the "labels pending" counter is honest.
    consumed_by_version = Column(String, nullable=True)


class ModelVersion(Base):
    """Model version registry, including both promoted and rejected candidates."""
    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True, index=True)
    version = Column(String, index=True, nullable=False)        # v1.0.3
    trained_at = Column(DateTime(timezone=True), default=_utcnow)
    n_base = Column(Integer, default=0)
    n_feedback = Column(Integer, default=0)

    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1 = Column(Float, nullable=True)
    pr_auc = Column(Float, nullable=True)
    fpr_at_90_recall = Column(Float, nullable=True)

    promoted = Column(Boolean, default=False)
    rejection_reason = Column(Text, nullable=True)
    artifact_path = Column(String, nullable=True)
    meta_json = Column(Text, nullable=True)     # confusion matrix, importances, PR curve


class IncidentFingerprint(Base):
    """
    Compact behavioural signature (techniques, timing profile, hour histogram)
    persisted separately from `incidents` across correlation rebuilds.
    """
    __tablename__ = "incident_fingerprints"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String, index=True, nullable=False)
    fingerprint_json = Column(Text, nullable=False)
    status = Column(String, default="open")
    opened_at = Column(DateTime(timezone=True), default=_utcnow)

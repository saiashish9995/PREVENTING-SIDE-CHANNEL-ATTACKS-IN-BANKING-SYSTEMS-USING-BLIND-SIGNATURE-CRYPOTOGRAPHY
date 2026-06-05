from __future__ import annotations

import json
from datetime import datetime
from decimal import Decimal
from uuid import uuid4

from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask_login import UserMixin

from app.extensions import db, login_manager, password_hasher


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    public_id = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid4()))
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.Text, nullable=False)
    upi_handle = db.Column(db.String(255), unique=True, nullable=False, index=True)
    upi_pin_hash = db.Column(db.Text, nullable=False)
    encrypted_identity = db.Column(db.Text, nullable=False)
    identity_iv = db.Column(db.String(64), nullable=False)
    identity_salt = db.Column(db.String(64), nullable=False)
    identity_nonce = db.Column(db.String(64), nullable=False)
    identity_commitment_hash = db.Column(db.String(64), nullable=False, index=True)
    blind_signature = db.Column(db.Text, nullable=False)
    aadhaar_mask = db.Column(db.String(32), nullable=False)
    dob_mask = db.Column(db.String(32), nullable=False)
    face_template = db.Column(db.Text, nullable=True)
    face_robust_templates = db.Column(db.Text, nullable=True)
    face_descriptor_count = db.Column(db.Integer, nullable=False, default=0)
    face_quality_score = db.Column(db.Float, nullable=True)
    face_enrolled_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    last_login_at = db.Column(db.DateTime, nullable=True)

    transactions = db.relationship("Transaction", back_populates="sender", lazy="dynamic")
    audit_logs = db.relationship("AuditLog", back_populates="actor", lazy="dynamic")

    def set_password(self, password: str) -> None:
        self.password_hash = password_hasher.hash(password)

    def verify_password(self, password: str) -> bool:
        try:
            return password_hasher.verify(self.password_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def set_upi_pin(self, upi_pin: str) -> None:
        self.upi_pin_hash = password_hasher.hash(upi_pin)

    def verify_upi_pin(self, upi_pin: str) -> bool:
        try:
            return password_hasher.verify(self.upi_pin_hash, upi_pin)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    @property
    def face_templates(self) -> list[list[float]]:
        if not self.face_template:
            return []
        return json.loads(self.face_template)

    @property
    def robust_face_templates(self) -> list[list[float]]:
        if not self.face_robust_templates:
            return []
        return json.loads(self.face_robust_templates)

    @property
    def has_face_enrollment(self) -> bool:
        return bool(self.face_enrolled_at and self.face_descriptor_count)


class Transaction(db.Model):
    __tablename__ = "transactions"

    id = db.Column(db.Integer, primary_key=True)
    reference_code = db.Column(db.String(20), unique=True, nullable=False, index=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    receiver_name = db.Column(db.String(120), nullable=False)
    receiver_upi = db.Column(db.String(255), nullable=False)
    amount = db.Column(db.Numeric(12, 2), nullable=False)
    note = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(32), nullable=False, default="pending")
    risk_tier = db.Column(db.String(32), nullable=False, default="low")
    face_required = db.Column(db.Boolean, nullable=False, default=False)
    face_verified = db.Column(db.Boolean, nullable=False, default=False)
    blind_token_validated = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)

    sender = db.relationship("User", back_populates="transactions")

    @property
    def amount_value(self) -> Decimal:
        return Decimal(self.amount or 0)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    channel = db.Column(db.String(16), nullable=False)
    event_type = db.Column(db.String(120), nullable=False)
    outcome = db.Column(db.String(32), nullable=False, default="success")
    severity = db.Column(db.String(16), nullable=False, default="info")
    payload = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    actor = db.relationship("User", back_populates="audit_logs")

    @property
    def payload_dict(self) -> dict:
        try:
            return json.loads(self.payload)
        except json.JSONDecodeError:
            return {"raw": self.payload}


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    return db.session.get(User, int(user_id))

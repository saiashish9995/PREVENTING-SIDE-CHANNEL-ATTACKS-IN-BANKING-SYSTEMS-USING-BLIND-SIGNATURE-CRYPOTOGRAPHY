from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from uuid import uuid4

from flask import current_app


def generate_reference_code() -> str:
    return f"TXN-{uuid4().hex[:10].upper()}"


def normalize_amount(value: str) -> Decimal:
    amount = Decimal(value)
    if amount <= 0:
        raise ValueError("Amount must be greater than zero.")
    return amount.quantize(Decimal("0.01"))


def classify_transaction_risk(amount: Decimal) -> tuple[str, bool]:
    high_value_threshold = Decimal(str(current_app.config["HIGH_VALUE_THRESHOLD"]))
    if amount >= high_value_threshold:
        return "high", True
    if amount >= high_value_threshold / 2:
        return "elevated", False
    return "low", False


def completed_timestamp() -> datetime:
    return datetime.utcnow()

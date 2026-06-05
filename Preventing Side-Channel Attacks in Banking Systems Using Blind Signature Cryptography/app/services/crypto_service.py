from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime


AADHAAR_RE = re.compile(r"^\d{12}$")
UPI_RE = re.compile(r"^[a-z0-9._-]{3,64}@[a-z]{2,16}$")


def normalize_email(value: str) -> str:
    return value.strip().lower()


def validate_aadhaar(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if not AADHAAR_RE.match(digits):
        raise ValueError("Aadhaar number must contain exactly 12 digits.")
    return digits


def validate_dob(value: str) -> str:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError("Date of birth must be in YYYY-MM-DD format.") from exc
    if parsed.year < 1900 or parsed > datetime.utcnow():
        raise ValueError("Date of birth is outside the accepted range.")
    return parsed.strftime("%Y-%m-%d")


def validate_upi_handle(value: str) -> str:
    candidate = value.strip().lower()
    if not UPI_RE.match(candidate):
        raise ValueError("UPI handle must look like name@bank.")
    return candidate


def validate_upi_pin(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 4:
        raise ValueError("UPI PIN must contain exactly 4 digits.")
    return digits


def mask_aadhaar(aadhaar: str) -> str:
    return f"XXXX-XXXX-{aadhaar[-4:]}"


def mask_dob(dob: str) -> str:
    return f"XX-XX-{dob[-4:]}"


def pad_sensitive_value(value: str, length: int) -> str:
    return value.ljust(length, "#")


def build_identity_commitment(aadhaar: str, dob: str, nonce: str) -> str:
    padded_aadhaar = pad_sensitive_value(aadhaar, 16)
    padded_dob = pad_sensitive_value(dob, 16)
    return f"{padded_aadhaar}|{padded_dob}|{nonce}"


def sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def generate_nonce(size: int = 16) -> str:
    return secrets.token_hex(size)

from __future__ import annotations

import time
from decimal import InvalidOperation

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models import Transaction
from app.services.audit_service import secure_event
from app.services.timing_guard import finalize_with_delay
from app.services.transaction_service import (
    classify_transaction_risk,
    completed_timestamp,
    generate_reference_code,
    normalize_amount,
)


payments_bp = Blueprint("payments", __name__, url_prefix="/payments")


@payments_bp.route("/new", methods=["GET", "POST"])
@login_required
def new_payment():
    if request.method == "POST":
        started_at = time.perf_counter()
        try:
            amount = normalize_amount(request.form.get("amount", "0"))
        except (InvalidOperation, ValueError):
            flash("Enter a valid amount greater than zero.", "error")
            return finalize_with_delay(render_template("payments/new_payment.html"), started_at)

        receiver_name = request.form.get("receiver_name", "").strip()
        receiver_upi = request.form.get("receiver_upi", "").strip().lower()
        note = request.form.get("note", "").strip()
        upi_pin = request.form.get("upi_pin", "").strip()

        if not receiver_name or not receiver_upi:
            flash("Receiver name and UPI ID are required.", "error")
            return finalize_with_delay(render_template("payments/new_payment.html"), started_at)

        if receiver_upi == current_user.upi_handle:
            flash("Choose a different receiver UPI ID.", "error")
            return finalize_with_delay(render_template("payments/new_payment.html"), started_at)

        if not current_user.verify_upi_pin(upi_pin):
            secure_event(
                "payment_pin_failed",
                {"receiver_upi": receiver_upi, "amount": str(amount)},
                actor=current_user,
                outcome="denied",
            )
            flash("UPI PIN verification failed.", "error")
            return finalize_with_delay(render_template("payments/new_payment.html"), started_at)

        risk_tier, face_required = classify_transaction_risk(amount)
        blind_valid = current_app.extensions["blind_signature"].verify_signature_hex(
            current_user.identity_commitment_hash,
            current_user.blind_signature,
        )

        transaction = Transaction(
            reference_code=generate_reference_code(),
            sender=current_user,
            receiver_name=receiver_name,
            receiver_upi=receiver_upi,
            amount=amount,
            note=note,
            status="pending_face_verification" if face_required else "success",
            risk_tier=risk_tier,
            face_required=face_required,
            face_verified=not face_required,
            blind_token_validated=blind_valid,
            completed_at=completed_timestamp() if not face_required else None,
        )
        db.session.add(transaction)
        db.session.commit()

        secure_event(
            "payment_created",
            {
                "reference_code": transaction.reference_code,
                "amount": str(amount),
                "receiver_upi": receiver_upi,
                "risk_tier": risk_tier,
                "blind_token_validated": blind_valid,
            },
            actor=current_user,
        )

        if face_required and not current_user.has_face_enrollment:
            flash("High-value transactions need biometric enrollment first.", "warning")
            return finalize_with_delay(
                redirect(
                    url_for(
                        "biometrics.enroll_face",
                        next=url_for("biometrics.verify_transaction", reference=transaction.reference_code),
                    )
                ),
                started_at,
            )

        if face_required:
            flash("Transaction is pending live face verification.", "warning")
            return finalize_with_delay(
                redirect(url_for("biometrics.verify_transaction", reference=transaction.reference_code)),
                started_at,
            )

        flash("Payment completed successfully through the simulated UPI rail.", "success")
        return finalize_with_delay(redirect(url_for("main.dashboard")), started_at)

    return render_template("payments/new_payment.html")

from __future__ import annotations

from datetime import datetime

from flask import Blueprint, current_app, jsonify, request, url_for
from flask_login import current_user, login_required, login_user

from app.extensions import db
from app.models import Transaction, User
from app.services.audit_service import insecure_event, secure_event
from app.services.biometric_service import dump_templates
from app.services.crypto_service import mask_aadhaar, mask_dob, normalize_email, validate_upi_handle, validate_upi_pin


api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/public-key")
def public_key():
    blind_service = current_app.extensions["blind_signature"]
    return jsonify(blind_service.public_components())


@api_bp.route("/blind-sign", methods=["POST"])
def blind_sign():
    payload = request.get_json(silent=True) or {}
    blinded_message = payload.get("blinded_message", "")
    if not blinded_message:
        return jsonify({"ok": False, "message": "Blinded message is required."}), 400

    try:
        blind_signature = current_app.extensions["blind_signature"].sign_blinded_hex(blinded_message)
    except ValueError as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400

    secure_event(
        "blind_signature_issued",
        {"message_size": len(blinded_message)},
        actor=current_user if current_user.is_authenticated else None,
    )
    return jsonify({"ok": True, "blind_signature": blind_signature})


@api_bp.route("/register", methods=["POST"])
def register_user():
    payload = request.get_json(silent=True) or {}
    required = [
        "full_name",
        "email",
        "password",
        "upi_handle",
        "upi_pin",
        "encrypted_identity",
        "identity_iv",
        "identity_salt",
        "identity_nonce",
        "identity_commitment_hash",
        "blind_signature",
        "aadhaar_mask",
        "dob_mask",
    ]
    missing = [field for field in required if not payload.get(field)]
    if missing:
        return jsonify({"ok": False, "message": f"Missing required fields: {', '.join(missing)}"}), 400

    email = normalize_email(payload["email"])
    try:
        upi_handle = validate_upi_handle(payload["upi_handle"])
        upi_pin = validate_upi_pin(payload["upi_pin"])
    except ValueError as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({"ok": False, "message": "Email already exists."}), 409
    if User.query.filter_by(upi_handle=upi_handle).first():
        return jsonify({"ok": False, "message": "UPI handle already exists."}), 409

    blind_service = current_app.extensions["blind_signature"]
    if not blind_service.verify_signature_hex(
        payload["identity_commitment_hash"],
        payload["blind_signature"],
    ):
        return jsonify({"ok": False, "message": "Blind signature verification failed."}), 400

    user = User(
        full_name=payload["full_name"].strip(),
        email=email,
        upi_handle=upi_handle,
        encrypted_identity=payload["encrypted_identity"],
        identity_iv=payload["identity_iv"],
        identity_salt=payload["identity_salt"],
        identity_nonce=payload["identity_nonce"],
        identity_commitment_hash=payload["identity_commitment_hash"],
        blind_signature=payload["blind_signature"],
        aadhaar_mask=payload["aadhaar_mask"],
        dob_mask=payload["dob_mask"],
    )
    user.set_password(payload["password"])
    user.set_upi_pin(upi_pin)
    db.session.add(user)
    db.session.commit()
    login_user(user)

    secure_event(
        "registration_completed",
        {
            "email": email,
            "upi_handle": upi_handle,
            "aadhaar_mask": payload["aadhaar_mask"],
            "ciphertext_size": len(payload["encrypted_identity"]),
            "blind_signature_valid": True,
        },
        actor=user,
    )

    return jsonify({"ok": True, "redirect_url": url_for("main.dashboard")})


@api_bp.route("/biometrics/enroll", methods=["POST"])
@login_required
def enroll_biometrics():
    payload = request.get_json(silent=True) or {}
    frames = payload.get("frames", [])
    if len(frames) < 3:
        return jsonify({"ok": False, "message": "Capture at least 3 frames for enrollment."}), 400

    biometric_service = current_app.extensions["biometric_service"]
    try:
        templates, robust_templates, average_quality = biometric_service.build_enrollment_bank(frames)
    except ValueError as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400

    current_user.face_template = dump_templates(templates)
    current_user.face_robust_templates = dump_templates(robust_templates)
    current_user.face_descriptor_count = len(templates) + len(robust_templates)
    current_user.face_quality_score = average_quality
    current_user.face_enrolled_at = datetime.utcnow()
    db.session.commit()

    secure_event(
        "biometric_enrollment_completed",
        {
            "descriptor_count": current_user.face_descriptor_count,
            "average_quality": round(average_quality, 4),
            "robust_template_count": len(robust_templates),
        },
        actor=current_user,
    )

    next_url = payload.get("next_url") or url_for("main.dashboard")
    return jsonify({"ok": True, "redirect_url": next_url})


@api_bp.route("/biometrics/verify/<reference>", methods=["POST"])
@login_required
def verify_biometrics(reference: str):
    transaction = Transaction.query.filter_by(reference_code=reference, sender_id=current_user.id).first()
    if not transaction:
        return jsonify({"ok": False, "message": "Transaction was not found."}), 404
    if not current_user.has_face_enrollment:
        return jsonify({"ok": False, "message": "Biometric enrollment is required first."}), 400

    payload = request.get_json(silent=True) or {}
    frame = payload.get("frame")
    if not frame:
        return jsonify({"ok": False, "message": "A live face capture is required."}), 400

    biometric_service = current_app.extensions["biometric_service"]
    try:
        result = biometric_service.verify_against_bank(
            frame,
            current_user.face_templates,
            current_user.robust_face_templates,
        )
    except ValueError as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400

    secure_event(
        "biometric_verification_attempt",
        {
            "reference_code": transaction.reference_code,
            "similarity": round(result.similarity, 4),
            "quality_score": round(result.quality_score, 4),
            "threshold": result.threshold,
            "verified": result.verified,
        },
        actor=current_user,
        outcome="success" if result.verified else "denied",
    )

    if not result.verified:
        return jsonify({"ok": False, "message": result.message, "similarity": result.similarity}), 401

    transaction.status = "success"
    transaction.face_verified = True
    transaction.completed_at = datetime.utcnow()
    db.session.commit()
    return jsonify({"ok": True, "redirect_url": url_for("main.dashboard"), "message": result.message})


@api_bp.route("/security-lab/log", methods=["POST"])
@login_required
def security_lab_log():
    payload = request.get_json(silent=True) or {}
    channel = payload.get("channel", "secure")
    sample_aadhaar = payload.get("sample_aadhaar", "")
    sample_dob = payload.get("sample_dob", "")

    if channel == "insecure":
        insecure_event(
            "plaintext_identity_demo",
            {"aadhaar": sample_aadhaar, "dob": sample_dob},
            actor=current_user,
        )
        return jsonify({"ok": True, "message": "Plaintext demo payload stored in the insecure log."})

    secure_event(
        "ciphertext_identity_demo",
        {
            "aadhaar_mask": mask_aadhaar(sample_aadhaar[-12:]) if sample_aadhaar else "not-supplied",
            "dob_mask": mask_dob(sample_dob) if sample_dob else "not-supplied",
        },
        actor=current_user,
    )
    return jsonify({"ok": True, "message": "Masked identity sample stored in the secure log."})

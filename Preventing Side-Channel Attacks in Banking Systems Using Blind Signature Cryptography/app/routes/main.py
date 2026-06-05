from __future__ import annotations

from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.models import AuditLog, Transaction


main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def home():
    return render_template("home.html")


@main_bp.route("/dashboard")
@login_required
def dashboard():
    transactions = (
        Transaction.query.filter_by(sender_id=current_user.id)
        .order_by(Transaction.created_at.desc())
        .limit(6)
        .all()
    )
    secure_log_count = AuditLog.query.filter_by(channel="secure", actor_id=current_user.id).count()
    insecure_log_count = AuditLog.query.filter_by(channel="insecure", actor_id=current_user.id).count()
    total_transactions = Transaction.query.filter_by(sender_id=current_user.id).count()
    successful_transactions = (
        Transaction.query.filter_by(sender_id=current_user.id, status="success").count()
    )
    return render_template(
        "dashboard.html",
        transactions=transactions,
        secure_log_count=secure_log_count,
        insecure_log_count=insecure_log_count,
        total_transactions=total_transactions,
        successful_transactions=successful_transactions,
    )


@main_bp.route("/identity-vault")
@login_required
def identity_vault():
    return render_template("identity_vault.html")


@main_bp.route("/security-lab")
@login_required
def security_lab():
    secure_logs = (
        AuditLog.query.filter_by(channel="secure")
        .order_by(AuditLog.created_at.desc())
        .limit(8)
        .all()
    )
    insecure_logs = (
        AuditLog.query.filter_by(channel="insecure")
        .order_by(AuditLog.created_at.desc())
        .limit(8)
        .all()
    )
    return render_template("security_lab.html", secure_logs=secure_logs, insecure_logs=insecure_logs)

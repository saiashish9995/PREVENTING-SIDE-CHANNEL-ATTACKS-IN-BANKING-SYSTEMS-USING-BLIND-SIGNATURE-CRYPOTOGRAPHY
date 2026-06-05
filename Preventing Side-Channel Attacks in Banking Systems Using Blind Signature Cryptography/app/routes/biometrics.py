from __future__ import annotations

from flask import Blueprint, render_template, request
from flask_login import current_user, login_required

from app.models import Transaction


biometrics_bp = Blueprint("biometrics", __name__, url_prefix="/biometrics")


@biometrics_bp.route("/enroll")
@login_required
def enroll_face():
    return render_template("biometrics/enroll.html", next_url=request.args.get("next"))


@biometrics_bp.route("/verify/<reference>")
@login_required
def verify_transaction(reference: str):
    transaction = Transaction.query.filter_by(reference_code=reference, sender_id=current_user.id).first_or_404()
    return render_template("biometrics/verify.html", transaction=transaction)

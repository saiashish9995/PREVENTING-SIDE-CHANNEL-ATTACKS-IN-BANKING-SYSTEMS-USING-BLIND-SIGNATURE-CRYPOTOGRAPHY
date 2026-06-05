from __future__ import annotations

import time

from argon2.exceptions import VerificationError, VerifyMismatchError
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app.extensions import db, password_hasher
from app.models import User
from app.services.audit_service import secure_event
from app.services.crypto_service import normalize_email
from app.services.timing_guard import finalize_with_delay


auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return render_template("auth/register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        started_at = time.perf_counter()
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()
        authenticated = False
        if user:
            authenticated = user.verify_password(password)
        else:
            try:
                password_hasher.verify(
                    current_app.config["DUMMY_PASSWORD_HASH"],
                    password or "no-password-supplied",
                )
            except (VerifyMismatchError, VerificationError):
                pass

        if not user or not authenticated:
            flash("Email or password is incorrect.", "error")
            secure_event(
                "login_failed",
                {"email": email, "reason": "invalid_credentials"},
                actor=user,
                outcome="denied",
            )
            return finalize_with_delay(render_template("auth/login.html"), started_at)

        user.last_login_at = db.func.now()
        db.session.commit()
        login_user(user)
        secure_event("login_success", {"email": email}, actor=user)
        flash("Welcome back. Secure banking controls are active.", "success")
        return finalize_with_delay(redirect(url_for("main.dashboard")), started_at)

    return render_template("auth/login.html")


@auth_bp.route("/logout")
@login_required
def logout():
    secure_event("logout", {"email": current_user.email}, actor=current_user)
    logout_user()
    flash("You have been signed out from the local banking demo.", "info")
    return redirect(url_for("main.home"))

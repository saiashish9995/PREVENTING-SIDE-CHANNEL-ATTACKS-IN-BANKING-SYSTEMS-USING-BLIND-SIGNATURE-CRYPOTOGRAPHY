from __future__ import annotations

from datetime import datetime
from pathlib import Path

from flask import Flask

from config import Config

from app.extensions import db, login_manager, password_hasher
from app.services.biometric_service import BiometricService
from app.services.blind_signature_service import BlindSignatureService


def create_app() -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    (Path(app.instance_path) / "logs").mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    app.config["DUMMY_PASSWORD_HASH"] = password_hasher.hash("timing-guard-placeholder")
    app.extensions["blind_signature"] = BlindSignatureService(
        Path(app.instance_path) / "blind_signature_private.pem",
        key_bits=app.config["BLIND_RSA_BITS"],
    )
    app.extensions["biometric_service"] = BiometricService(app.config["FACE_MATCH_THRESHOLD"])

    from app.routes.api import api_bp
    from app.routes.auth import auth_bp
    from app.routes.biometrics import biometrics_bp
    from app.routes.main import main_bp
    from app.routes.payments import payments_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(payments_bp)
    app.register_blueprint(biometrics_bp)
    app.register_blueprint(api_bp)

    @app.template_filter("currency")
    def currency_filter(value) -> str:
        return f"Rs. {float(value):,.2f}"

    @app.context_processor
    def inject_globals() -> dict:
        return {
            "now": datetime.utcnow(),
            "high_value_threshold": app.config["HIGH_VALUE_THRESHOLD"],
        }

    with app.app_context():
        from app import models  # noqa: F401

        db.create_all()

    return app

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from flask import current_app

from app.extensions import db
from app.models import AuditLog, User


def _log_path(channel: str) -> Path:
    log_dir = Path(current_app.instance_path) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir / f"{channel}_audit.log"


def log_event(
    channel: str,
    event_type: str,
    payload: dict,
    actor: User | None = None,
    outcome: str = "success",
    severity: str = "info",
) -> None:
    event = AuditLog(
        channel=channel,
        event_type=event_type,
        payload=json.dumps(payload, sort_keys=True),
        actor=actor,
        outcome=outcome,
        severity=severity,
    )
    db.session.add(event)
    db.session.commit()

    file_payload = {
        "timestamp": datetime.utcnow().isoformat(),
        "channel": channel,
        "event_type": event_type,
        "outcome": outcome,
        "severity": severity,
        "actor": actor.email if actor else None,
        "payload": payload,
    }
    with _log_path(channel).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(file_payload, sort_keys=True) + "\n")


def secure_event(event_type: str, payload: dict, actor: User | None = None, outcome: str = "success") -> None:
    log_event("secure", event_type, payload, actor=actor, outcome=outcome)


def insecure_event(
    event_type: str,
    payload: dict,
    actor: User | None = None,
    outcome: str = "success",
) -> None:
    log_event("insecure", event_type, payload, actor=actor, outcome=outcome, severity="warning")

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import Alert, SecurityEvent


SEVERITIES = {1: "high", 2: "medium", 3: "low", 4: "info"}


def _timestamp(value) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def normalize_event(payload: dict, source: str = "api") -> dict:
    """Normalize a Suricata EVE record or a generic security event."""
    if not isinstance(payload, dict):
        raise ValueError("An event must be a JSON object")
    alert = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
    event_source = "suricata" if source == "suricata" or payload.get("event_type") == "alert" else source
    event_type = str(payload.get("event_type", payload.get("category", "uncategorized"))).lower()
    category = "network_alert" if event_type == "alert" and event_source == "suricata" else event_type
    severity_value = alert.get("severity", payload.get("severity", "info"))
    try:
        severity = SEVERITIES.get(int(severity_value), "info")
    except (TypeError, ValueError):
        severity = str(severity_value).lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "info"
    signature = alert.get("signature") or payload.get("signature")
    description = (
        alert.get("signature")
        or payload.get("description")
        or payload.get("message")
        or str(signature or "Security event")
    )
    return {
        "timestamp": _timestamp(payload.get("timestamp")),
        "source": event_source,
        "source_ip": payload.get("src_ip") or payload.get("source_ip"),
        "destination_ip": payload.get("dest_ip") or payload.get("destination_ip"),
        "protocol": payload.get("proto") or payload.get("protocol"),
        "category": category,
        "severity": severity,
        "signature": signature,
        "description": str(description)[:2000],
        "is_demo": bool(payload.get("is_demo", False)),
        "raw_event": json.dumps(payload, sort_keys=True, separators=(",", ":")),
    }


def ingest_event(db: Session, payload: dict, source: str = "api") -> tuple[SecurityEvent, bool]:
    normalized = normalize_event(payload, source)
    fingerprint_data = {key: value for key, value in normalized.items() if key != "raw_event"}
    canonical = json.dumps(fingerprint_data, sort_keys=True, default=lambda value: value.isoformat())
    fingerprint = hashlib.sha256(canonical.encode()).hexdigest()

    existing = db.scalar(select(SecurityEvent).where(SecurityEvent.fingerprint == fingerprint))
    if existing:
        return existing, False

    event = SecurityEvent(fingerprint=fingerprint, **normalized)
    db.add(event)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        duplicate = db.scalar(select(SecurityEvent).where(SecurityEvent.fingerprint == fingerprint))
        if duplicate is not None:
            return duplicate, False
        raise

    if event.source == "suricata" and event.category == "network_alert":
        db.add(
            Alert(
                event=event,
                rule_id="SURICATA-ALERT",
                rule_name=event.signature or "Suricata signature match",
                severity=event.severity,
            )
        )
    elif event.category in {"authentication_failure", "auth_failure"} and event.source_ip:
        from datetime import timedelta

        since = event.timestamp - timedelta(minutes=5)
        attempts = db.scalar(
            select(func.count(SecurityEvent.id))
            .where(
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.category.in_(("authentication_failure", "auth_failure")),
                SecurityEvent.timestamp >= since,
            )
        )
        if attempts >= 5:
            db.add(
                Alert(
                    event=event,
                    rule_id="AUTH-001",
                    rule_name="Repeated authentication failures",
                    severity="high",
                )
            )
    db.commit()
    db.refresh(event)
    return event, True

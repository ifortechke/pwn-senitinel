import asyncio
import hashlib
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .collectors import tail_suricata_eve
from .config import DATABASE_URL, SURICATA_EVE_PATH
from .database import Base, create_database
from .ingestion import ingest_event
from .models import Alert, AppSetting, SecurityEvent


WEB_ROOT = Path(__file__).parent / "static"


def create_app(database_url: str = DATABASE_URL) -> FastAPI:
    engine, session_factory = create_database(database_url)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        Base.metadata.create_all(engine)
        collector = (
            asyncio.create_task(tail_suricata_eve(Path(SURICATA_EVE_PATH), session_factory))
            if SURICATA_EVE_PATH
            else None
        )
        try:
            yield
        finally:
            if collector is not None:
                collector.cancel()
                try:
                    await collector
                except asyncio.CancelledError:
                    pass

    application = FastAPI(
        title="PWNSS Sentinel",
        version="1.0.0",
        description="Security event ingestion and detection API.",
        lifespan=lifespan,
    )

    def get_db():
        with session_factory() as db:
            yield db

    def require_api_key(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        db: Session = Depends(get_db),
    ):
        saved_hash = db.get(AppSetting, "ingest_api_key_sha256")
        if saved_hash is None:
            raise HTTPException(status_code=503, detail="Ingestion key is not configured")
        supplied_hash = hashlib.sha256((x_api_key or "").encode()).hexdigest()
        if not x_api_key or not secrets.compare_digest(supplied_hash, saved_hash.value):
            raise HTTPException(status_code=401, detail="Invalid API key")

    application.mount("/static", StaticFiles(directory=WEB_ROOT), name="static")

    @application.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(WEB_ROOT / "index.html")

    @application.get("/health")
    def health():
        return {"status": "ok", "service": "PWNSS Sentinel"}

    @application.post("/api/v1/ingest/suricata", status_code=202)
    def ingest_suricata(
        payload: dict,
        _: None = Depends(require_api_key),
        db: Session = Depends(get_db),
    ):
        event, created = ingest_event(db, payload, "suricata")
        return {"id": event.id, "created": created, "severity": event.severity}

    @application.post("/api/v1/ingest/events", status_code=202)
    def ingest_generic(
        payload: dict,
        _: None = Depends(require_api_key),
        db: Session = Depends(get_db),
    ):
        event, created = ingest_event(db, payload)
        return {"id": event.id, "created": created, "severity": event.severity}

    @application.get("/api/v1/dashboard")
    def dashboard_data(
        _: None = Depends(require_api_key),
        db: Session = Depends(get_db),
    ):
        totals = db.scalar(select(func.count(SecurityEvent.id))) or 0
        severities = {
            name: db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.severity == name)) or 0
            for name in ("critical", "high", "medium", "low", "info")
        }
        return {
            "total_events": totals,
            "total_alerts": db.scalar(select(func.count(Alert.id))) or 0,
            "severity": severities,
            "recent_events": [_event_summary(row) for row in db.scalars(
                select(SecurityEvent).order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).limit(25)
            )],
        }

    @application.get("/api/v1/events")
    def list_events(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        severity: str | None = None,
        source: str | None = None,
        source_ip: str | None = None,
        _: None = Depends(require_api_key),
        db: Session = Depends(get_db),
    ):
        query = select(SecurityEvent)
        if severity:
            query = query.where(SecurityEvent.severity == severity.lower())
        if source:
            query = query.where(SecurityEvent.source == source.lower())
        if source_ip:
            query = query.where(SecurityEvent.source_ip == source_ip)
        rows = db.scalars(query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).limit(limit).offset(offset))
        return [_event_summary(row) for row in rows]

    @application.get("/api/v1/alerts")
    def list_alerts(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        _: None = Depends(require_api_key),
        db: Session = Depends(get_db),
    ):
        rows = db.execute(
            select(Alert, SecurityEvent)
            .join(SecurityEvent)
            .order_by(Alert.created_at.desc(), Alert.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return [
            {
                **_event_summary(event),
                "alert_id": alert.id,
                "rule_id": alert.rule_id,
                "rule_name": alert.rule_name,
                "reviewed": alert.reviewed,
            }
            for alert, event in rows
        ]

    @application.websocket("/api/v1/events/live")
    async def live_events(websocket: WebSocket):
        await websocket.accept()
        try:
            supplied_key = await asyncio.wait_for(websocket.receive_text(), timeout=10)
            with session_factory() as db:
                saved_hash = db.get(AppSetting, "ingest_api_key_sha256")
                supplied_hash = hashlib.sha256(supplied_key.encode()).hexdigest()
                if saved_hash is None or not secrets.compare_digest(supplied_hash, saved_hash.value):
                    await websocket.close(code=1008)
                    return
                last_id = db.scalar(select(func.max(SecurityEvent.id))) or 0
            while True:
                with session_factory() as db:
                    rows = db.scalars(
                        select(SecurityEvent)
                        .where(SecurityEvent.id > last_id)
                        .order_by(SecurityEvent.id)
                        .limit(100)
                    ).all()
                    for event in rows:
                        await websocket.send_json(_event_summary(event))
                        last_id = event.id
                await asyncio.sleep(1)
        except (WebSocketDisconnect, asyncio.TimeoutError):
            return

    application.state.session_factory = session_factory
    return application


def _event_summary(event: SecurityEvent) -> dict:
    return {
        "id": event.id,
        "timestamp": event.timestamp.isoformat(),
        "source": event.source,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "protocol": event.protocol,
        "category": event.category,
        "severity": event.severity,
        "signature": event.signature,
        "description": event.description,
        "status": event.status,
        "is_demo": event.is_demo,
    }


app = create_app()

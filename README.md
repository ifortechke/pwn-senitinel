# PWNSS Sentinel

**Monitor. Detect. Investigate. Respond.**

PWNSS Sentinel is an open-source security monitoring foundation. This repository currently provides a working Suricata EVE JSON ingestion path, event deduplication, initial detection rules, a protected REST API, live event WebSocket, and a dashboard backed by persisted records. Integrations and findings are only reported when configured or ingested; the application does not invent monitoring results.

## Start locally

Requires Python 3.10+.

```sh
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m app.cli init-db
python -m app.cli rotate-ingest-key
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Copy the one-time ingestion key into the dashboard to query the protected API. The database stores a salted scrypt hash, never the plaintext key. Keep the key out of source control and rotate it with `python -m app.cli rotate-ingest-key`. The default database is a local SQLite file. Set `DATABASE_URL` to a PostgreSQL URL for a deployment.

### Docker Compose

Copy `.env.example` to `.env`, set a strong `POSTGRES_PASSWORD` (for example, `openssl rand -hex 32`), then run:

```sh
docker compose up --build -d
docker compose exec app python -m app.cli rotate-ingest-key
```

The web service is bound to localhost on port 8000. Put an authenticated TLS reverse proxy in front of it before remote access. Back up the `postgres_data` volume before updates.

## Ingest Suricata

Set `SURICATA_EVE_PATH` to the explicitly configured EVE JSON path to enable the optional local tail collector. It reads complete JSON lines as they are appended and handles file rotation/truncation; missing paths are retried. Alternatively, the protected API accepts individual Suricata EVE records:

```sh
curl -X POST http://127.0.0.1:8000/api/v1/ingest/suricata \
  -H "X-API-Key: $PWNSS_INGEST_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @eve-alert.json
```

The service does not assume `/var/log/suricata/eve.json` exists and does not scan networks. Configure the path only for a local, authorized Suricata sensor. Suricata `alert.severity` values 1–4 normalize to high, medium, low, and info. Signature matches create alert records. Five authentication-failure events from one source IP within five minutes trigger the initial correlation rule.

## API and validation

- `GET /health` — liveness
- `GET /api/v1/dashboard` — persisted event and alert totals
- `GET /api/v1/events` — paginated/filterable event records
- `GET /api/v1/alerts` — detection matches
- `POST /api/v1/ingest/suricata` and `/api/v1/ingest/events` — protected ingestion (`X-API-Key`)
- `WS /api/v1/events/live` — provide the key as the first WebSocket message, then receive new events
- `GET /docs` — OpenAPI documentation

Run focused tests with:

```sh
cd backend
python -m unittest discover -s tests -v
```

## Current scope

This is the first functional vertical slice, not yet the full SOC platform described in the project vision. User accounts/RBAC, Alembic migrations, Wazuh and MikroTik integrations, device and vulnerability management, incident workflows, PDF reporting, audit logs, and the full React application remain planned work. Do not expose the API publicly without adding organization-appropriate identity, access control, TLS, backups, and operational hardening.

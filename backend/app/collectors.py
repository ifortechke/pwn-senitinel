import asyncio
import json
import logging
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from .ingestion import ingest_event


logger = logging.getLogger(__name__)


def _read_batch(path: Path, position: int, identity: tuple[int, int] | None):
    stat = path.stat()
    current_identity = (stat.st_dev, stat.st_ino)
    if identity != current_identity or stat.st_size < position:
        position = 0
    records = []
    with path.open("r", encoding="utf-8") as stream:
        stream.seek(position)
        for _ in range(500):
            line = stream.readline()
            if not line:
                break
            if not line.endswith("\n"):
                break
            position = stream.tell()
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logger.warning("Skipping an invalid JSON record in configured Suricata EVE file")
                continue
            if isinstance(record, dict):
                records.append(record)
    return records, position, current_identity


async def tail_suricata_eve(path: Path, session_factory: sessionmaker):
    """Ingest complete JSON lines from an explicitly configured local EVE file."""
    position = 0
    identity = None
    while True:
        try:
            records, next_position, next_identity = await asyncio.to_thread(
                _read_batch, path, position, identity
            )
            if records:
                with session_factory() as db:
                    for record in records:
                        try:
                            ingest_event(db, record, "suricata")
                        except (TypeError, ValueError):
                            logger.warning("Skipping an invalid event in configured Suricata EVE file")
                position = next_position
                identity = next_identity
            else:
                position = next_position
                identity = next_identity
        except FileNotFoundError:
            logger.info("Configured Suricata EVE file is not available yet")
        except OSError:
            logger.exception("Unable to read configured Suricata EVE file")
        except SQLAlchemyError:
            logger.exception("Unable to persist events from configured Suricata EVE file; will retry")
        await asyncio.sleep(1)

import hashlib
import secrets

from .config import DATABASE_URL
from .database import Base, create_database
from .models import AppSetting


def main():
    import argparse

    parser = argparse.ArgumentParser(description="PWNSS Sentinel administration")
    parser.add_argument("command", choices=("init-db", "rotate-ingest-key"))
    args = parser.parse_args()

    engine, session_factory = create_database(DATABASE_URL)
    Base.metadata.create_all(engine)
    if args.command == "rotate-ingest-key":
        key = secrets.token_urlsafe(32)
        with session_factory.begin() as db:
            setting = db.get(AppSetting, "ingest_api_key_sha256")
            hashed = hashlib.sha256(key.encode()).hexdigest()
            if setting is None:
                db.add(AppSetting(key="ingest_api_key_sha256", value=hashed))
            else:
                setting.value = hashed
        print("New ingestion key (shown once):")
        print(key)
    else:
        print("Database schema initialized.")


if __name__ == "__main__":
    main()

import os


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./pwnss-sentinel.db")
HOST = os.getenv("PWNSS_HOST", "127.0.0.1")
PORT = int(os.getenv("PWNSS_PORT", "8000"))
SURICATA_EVE_PATH = os.getenv("SURICATA_EVE_PATH")

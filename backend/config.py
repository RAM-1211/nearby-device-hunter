import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY")
    if not SECRET_KEY:
        # Generated per-run if not set via environment; sessions won't
        # survive a restart, which is safer than shipping a fixed default.
        import secrets
        SECRET_KEY = secrets.token_hex(32)

    APP_NAME = "Nearby Device Hunter"
    VERSION = "v9.11"

    HOST = os.getenv("HOST", "127.0.0.1")   # bind to localhost by default; set HOST=0.0.0.0 deliberately
    PORT = int(os.getenv("PORT", 8080))
    DEBUG = os.getenv("DEBUG", "False") == "True"

    DEFAULT_SCAN_TIMEOUT = int(os.getenv("SCAN_TIMEOUT", 30))
    WIFI_INTERFACE = os.getenv("WIFI_INTERFACE")   # None = let nmcli pick
    BT_ADAPTER = os.getenv("BT_ADAPTER", "hci0")

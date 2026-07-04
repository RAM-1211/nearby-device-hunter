"""
Nearby Device Hunter v9.11 - Flask Backend
Database: SQLite (auto-created, no setup needed)

This tool performs real, low-impact network asset discovery on networks
and devices you own or are explicitly authorized to test. It does not
attempt to gain access to, crack, or exploit anything it finds.
"""
import sys, os, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, jsonify

try:
    from flask_cors import CORS
    HAS_CORS = True
except ImportError:
    HAS_CORS = False

from config import Config
from src.database import init_db
from src.api.user_controller import user_bp
from src.api.device_controller import device_bp
from src.api.scan_controller import scan_bp
from src.api.service_controller import service_bp

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    G = Fore.GREEN; Y = Fore.YELLOW; C = Fore.CYAN; BR = Style.BRIGHT; RS = Style.RESET_ALL
except ImportError:
    G = Y = C = BR = RS = ""

REQUIRED_TOOLS = {
    "arp-scan": "Layer-2 LAN enumeration",
    "nmap": "Service/version fingerprinting",
    "nmcli": "WiFi access-point discovery",
    "bluetoothctl": "Bluetooth/BLE discovery",
}


def _tool_status_lines():
    lines = []
    for tool, purpose in REQUIRED_TOOLS.items():
        present = shutil.which(tool) is not None
        mark = f"{G}✓ found{RS}" if present else f"{Y}✗ missing{RS}"
        lines.append(f"    {tool:<14} {mark:<20} {purpose}")
    return lines


def create_app():
    init_db()

    app = Flask(__name__, static_folder="static", static_url_path="")
    app.config.from_object(Config)

    if HAS_CORS:
        CORS(app, resources={r"/api/*": {"origins": "*"}})
    else:
        @app.after_request
        def add_cors(response):
            response.headers["Access-Control-Allow-Origin"] = "*"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization"
            response.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"
            return response

        @app.before_request
        def handle_options():
            from flask import request
            if request.method == "OPTIONS":
                return jsonify({}), 200

    app.register_blueprint(user_bp)
    app.register_blueprint(device_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(service_bp)

    @app.route("/")
    def index():
        return app.send_static_file("login.html")

    @app.route("/health")
    def health():
        tool_status = {t: (shutil.which(t) is not None) for t in REQUIRED_TOOLS}
        return jsonify({
            "status": "ONLINE", "app": Config.APP_NAME, "version": Config.VERSION,
            "db": "SQLite", "engines": ["ARP", "WIFI", "BLUETOOTH"],
            "tool_availability": tool_status,
        }), 200

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Endpoint not found"}), 404

    @app.errorhandler(500)
    def server_error(e):
        return jsonify({"error": "Internal server error"}), 500

    return app


if __name__ == "__main__":
    app = create_app()
    cors_status = "flask-cors" if HAS_CORS else "built-in (no flask-cors needed)"

    print(f"""
{BR}{G}╔══════════════════════════════════════════════════════════════════╗
║   Nearby Device Hunter v9.11 — Network Asset Inventory             ║
║   Server   : http://{Config.HOST}:{Config.PORT:<44}║
║   Database : SQLite (auto-created)                                 ║
║   CORS     : {cors_status:<55}║
║   Engines  : ARP LAN scan · WiFi AP scan · Bluetooth discovery      ║
╚══════════════════════════════════════════════════════════════════╝{RS}
""")
    print(f"{BR}{C}System tool availability:{RS}")
    for line in _tool_status_lines():
        print(line)
    print(f"""
{Y}⚠ AUTHORIZATION NOTICE{RS}
   Only run scans against networks and devices you own or are
   explicitly authorized to assess (e.g. your own home network, or a
   university lab environment approved by your supervisor/ethics board).
   Every scan session requires a scope_note describing that authorization.
""")
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG, use_reloader=False)

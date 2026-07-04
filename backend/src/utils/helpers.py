"""
Nearby Device Hunter v9.11 - Utility Helpers
"""
import json
from datetime import datetime


def mac_to_oui(mac: str) -> str:
    """Extract the OUI (first 3 octets) prefix from a MAC address."""
    if not mac or mac == 'N/A':
        return 'UNKNOWN'
    return mac[:8].upper()


def format_datetime(dt) -> str:
    if isinstance(dt, datetime):
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    return str(dt) if dt else None


def safe_json(data) -> dict:
    """Safely parse a JSON string or pass through a dict."""
    if isinstance(data, dict):
        return data
    if isinstance(data, str):
        try:
            return json.loads(data)
        except (TypeError, ValueError):
            return {}
    return {}


def protocol_color(protocol: str) -> str:
    """UI accent color per discovery engine."""
    colors = {
        'LAN': '#00c2ff',
        'WIFI_AP': '#00ff88',
        'BLUETOOTH': '#0088ff',
    }
    return colors.get((protocol or '').upper(), '#8892a0')

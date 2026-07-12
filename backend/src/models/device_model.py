import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.database import execute_query, execute_one
import json


class DeviceModel:
    """
    Asset table keyed by (device_key, protocol). A rescan of an already-known
    physical device UPDATEs last_seen / signal / payload rather than creating
    a duplicate row - this is the "indexed by unique physical identifier"
    requirement implemented as a real upsert, not an append-only log.
    """

    @staticmethod
    def upsert(data, session_id):
        existing = execute_one(
            "SELECT id, ip_address FROM devices WHERE device_key=%s AND protocol=%s",
            (data['device_key'], data['protocol'])
        )
        payload_json = json.dumps(data.get('payload', {}))

        if existing:
            old_ip = existing.get('ip_address')
            new_ip = data.get('ip_address')
            execute_query(
                """UPDATE devices SET
                     ip_address=%s, hostname=%s, vendor=%s, signal_strength=%s,
                     payload=%s, os_guess=%s, os_guess_method=%s, device_type=%s,
                     uptime_seconds=%s, last_seen=CURRENT_TIMESTAMP, last_session_id=%s
                   WHERE id=%s""",
                (new_ip, data.get('hostname'), data.get('vendor'),
                 data.get('signal_strength'), payload_json,
                 data.get('os_guess'), data.get('os_guess_method'),
                 data.get('device_type'), data.get('uptime_seconds'),
                 session_id, existing['id']),
                fetch=False
            )
            device_id = existing['id']

            if new_ip and old_ip and new_ip != old_ip:
                DeviceModel._log_event(
                    device_id, data['device_key'], 'IP_CHANGED',
                    f"{data.get('hostname') or data['device_key']} moved from "
                    f"{old_ip} to {new_ip}"
                )

            DeviceModel._record_signal(device_id, data.get('signal_strength'))
            return DeviceModel.get_by_id(device_id), False  # False = not newly created

        did = execute_query(
            """INSERT INTO devices
                 (device_key, protocol, ip_address, hostname, vendor,
                  signal_strength, payload, os_guess, os_guess_method,
                  device_type, uptime_seconds, last_session_id)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (data['device_key'], data['protocol'], data.get('ip_address'),
             data.get('hostname'), data.get('vendor'), data.get('signal_strength'),
             payload_json, data.get('os_guess'), data.get('os_guess_method'),
             data.get('device_type'), data.get('uptime_seconds'), session_id),
            fetch=False
        )

        DeviceModel._log_event(
            did, data['device_key'], 'NEW_DEVICE',
            f"New device observed: {data.get('hostname') or data['device_key']} "
            f"({data['protocol']}, {data.get('ip_address') or 'no IP'})"
        )
        DeviceModel._record_signal(did, data.get('signal_strength'))
        return DeviceModel.get_by_id(did), True  # True = newly created

    @staticmethod
    def _record_signal(device_id, signal_strength):
        """Log an RSSI observation so the dashboard can chart it over time."""
        if signal_strength is None:
            return
        execute_query(
            "INSERT INTO signal_history (device_id, signal_strength) VALUES (%s,%s)",
            (device_id, signal_strength), fetch=False
        )

    @staticmethod
    def _log_event(device_id, device_key, event_type, details):
        execute_query(
            """INSERT INTO device_events (device_id, device_key, event_type, details)
               VALUES (%s,%s,%s,%s)""",
            (device_id, device_key, event_type, details), fetch=False
        )

    @staticmethod
    def get_signal_history(device_id, limit=200):
        """Chronological RSSI readings for a device, oldest first, for charting."""
        rows = execute_query(
            """SELECT signal_strength, recorded_at FROM signal_history
               WHERE device_id=%s ORDER BY recorded_at DESC LIMIT %s""",
            (device_id, limit)
        )
        return list(reversed(rows))

    @staticmethod
    def get_events(limit=100, unacknowledged_only=False):
        sql = "SELECT * FROM device_events"
        if unacknowledged_only:
            sql += " WHERE acknowledged=0"
        sql += " ORDER BY occurred_at DESC LIMIT %s"
        return execute_query(sql, (limit,))

    @staticmethod
    def acknowledge_event(event_id):
        execute_query(
            "UPDATE device_events SET acknowledged=1 WHERE id=%s", (event_id,), fetch=False
        )

    @staticmethod
    def unacknowledge_event(event_id):
        execute_query(
            "UPDATE device_events SET acknowledged=0 WHERE id=%s", (event_id,), fetch=False
        )

    @staticmethod
    def get_all(protocol=None, session_id=None):
        sql = "SELECT * FROM devices WHERE 1=1"
        params = []
        if protocol:
            sql += " AND protocol=%s"; params.append(protocol)
        if session_id:
            sql += " AND last_session_id=%s"; params.append(session_id)
        sql += " ORDER BY last_seen DESC"
        rows = execute_query(sql, params)
        for r in rows:
            try:
                r['payload'] = json.loads(r['payload']) if r['payload'] else {}
            except (TypeError, ValueError):
                r['payload'] = {}
        return rows

    @staticmethod
    def get_by_id(did):
        d = execute_one("SELECT * FROM devices WHERE id=%s", (did,))
        if not d:
            raise ValueError("Device not found")
        try:
            d['payload'] = json.loads(d['payload']) if d['payload'] else {}
        except (TypeError, ValueError):
            d['payload'] = {}
        return d

    @staticmethod
    def delete(did):
        execute_query("DELETE FROM devices WHERE id=%s", (did,), fetch=False)

    @staticmethod
    def get_stats():
        total = execute_one("SELECT COUNT(*) as c FROM devices")['c']
        by_proto = execute_query(
            "SELECT protocol, COUNT(*) as count FROM devices GROUP BY protocol"
        )
        stale_cutoff = "datetime('now', '-1 hour')"
        active = execute_one(
            f"SELECT COUNT(*) as c FROM devices WHERE last_seen >= {stale_cutoff}"
        )['c']
        return {'total': total, 'active_last_hour': active, 'by_protocol': by_proto}

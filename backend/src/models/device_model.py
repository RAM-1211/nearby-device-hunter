import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.database import execute_query, execute_one, USE_POSTGRES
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
            "SELECT id FROM devices WHERE device_key=%s AND protocol=%s",
            (data['device_key'], data['protocol'])
        )
        payload_json = json.dumps(data.get('payload', {}))
        if existing:
            execute_query(
                """UPDATE devices SET
                     ip_address=%s, hostname=%s, vendor=%s, signal_strength=%s,
                     payload=%s, last_seen=CURRENT_TIMESTAMP, last_session_id=%s
                   WHERE id=%s""",
                (data.get('ip_address'), data.get('hostname'), data.get('vendor'),
                 data.get('signal_strength'), payload_json, session_id, existing['id']),
                fetch=False
            )
            return DeviceModel.get_by_id(existing['id']), False  # False = not newly created
        did = execute_query(
            """INSERT INTO devices
                 (device_key, protocol, ip_address, hostname, vendor,
                  signal_strength, payload, last_session_id)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (data['device_key'], data['protocol'], data.get('ip_address'),
             data.get('hostname'), data.get('vendor'), data.get('signal_strength'),
             payload_json, session_id),
            fetch=False
        )
        return DeviceModel.get_by_id(did), True  # True = newly created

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
        # NOTE: "last hour" cutoff uses backend-specific syntax, since
        # Postgres and SQLite disagree on relative-time expressions.
        if USE_POSTGRES:
            active = execute_one(
                "SELECT COUNT(*) as c FROM devices WHERE last_seen >= NOW() - INTERVAL '1 hour'"
            )['c']
        else:
            active = execute_one(
                "SELECT COUNT(*) as c FROM devices WHERE last_seen >= datetime('now', '-1 hour')"
            )['c']
        return {'total': total, 'active_last_hour': active, 'by_protocol': by_proto}

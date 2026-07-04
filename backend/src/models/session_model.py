import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.database import execute_query, execute_one
from datetime import datetime


class SessionModel:

    @staticmethod
    def create(user_id, engines, scope_note=None):
        sid = execute_query(
            "INSERT INTO scan_sessions (user_id, engines, scope_note, status) VALUES (%s,%s,%s,'RUNNING')",
            (user_id, ','.join(engines), scope_note),
            fetch=False
        )
        return SessionModel.get_by_id(sid)

    @staticmethod
    def get_all(user_id=None):
        sql = "SELECT * FROM scan_sessions"
        params = []
        if user_id:
            sql += " WHERE user_id=%s"; params.append(user_id)
        sql += " ORDER BY started_at DESC"
        return execute_query(sql, params)

    @staticmethod
    def get_by_id(sid):
        s = execute_one("SELECT * FROM scan_sessions WHERE id=%s", (sid,))
        if not s:
            raise ValueError("Session not found")
        return s

    @staticmethod
    def update_status(sid, status, devices_found=None):
        fields = ["status=%s"]
        vals = [status]
        if status in ('COMPLETE', 'FAILED'):
            fields.append("ended_at=CURRENT_TIMESTAMP")
        if devices_found is not None:
            fields.append("devices_found=%s"); vals.append(devices_found)
        vals.append(sid)
        execute_query(f"UPDATE scan_sessions SET {', '.join(fields)} WHERE id=%s", vals, fetch=False)
        return SessionModel.get_by_id(sid)

    @staticmethod
    def delete(sid):
        execute_query("DELETE FROM scan_sessions WHERE id=%s", (sid,), fetch=False)

    @staticmethod
    def add_log(session_id, message, engine=None, level='INFO'):
        execute_query(
            "INSERT INTO scan_logs (session_id, level, engine, message) VALUES (%s,%s,%s,%s)",
            (session_id, level, engine, message), fetch=False
        )

    @staticmethod
    def get_logs(session_id, limit=200):
        return execute_query(
            "SELECT * FROM scan_logs WHERE session_id=%s ORDER BY logged_at DESC LIMIT %s",
            (session_id, limit)
        )

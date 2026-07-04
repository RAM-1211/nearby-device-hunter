import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from src.database import execute_query, execute_one
import uuid, hashlib, secrets


class UserModel:
    """
    Password storage uses PBKDF2-HMAC-SHA256 with a per-user random salt,
    replacing the earlier unsalted single-round SHA-256 (which is not
    acceptable for credential storage even in a student project).
    """

    ITERATIONS = 200_000

    @staticmethod
    def _hash(password, salt=None):
        salt = salt or secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            'sha256', password.encode(), bytes.fromhex(salt), UserModel.ITERATIONS
        ).hex()
        return digest, salt

    @staticmethod
    def register(name, email, password, role='USER'):
        existing = execute_one("SELECT id FROM users WHERE email=%s", (email,))
        if existing:
            raise ValueError("Email already registered")
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters")
        api_key = f"NDH-{str(uuid.uuid4()).upper()[:8]}"
        pw_hash, salt = UserModel._hash(password)
        uid = execute_query(
            "INSERT INTO users (name, email, password_hash, salt, role, api_key) VALUES (%s,%s,%s,%s,%s,%s)",
            (name, email, pw_hash, salt, role, api_key), fetch=False
        )
        return execute_one("SELECT id, name, email, role, api_key, created_at FROM users WHERE id=%s", (uid,))

    @staticmethod
    def login(email, password):
        row = execute_one(
            "SELECT id, name, email, role, api_key, created_at, password_hash, salt FROM users WHERE email=%s",
            (email,)
        )
        if not row:
            raise ValueError("Invalid credentials")
        check, _ = UserModel._hash(password, row['salt'])
        if not secrets.compare_digest(check, row['password_hash']):
            raise ValueError("Invalid credentials")
        row.pop('password_hash'); row.pop('salt')
        return row

    @staticmethod
    def get_all():
        return execute_query("SELECT id, name, email, role, api_key, created_at FROM users ORDER BY id DESC")

    @staticmethod
    def get_by_id(uid):
        user = execute_one("SELECT id, name, email, role, api_key, created_at FROM users WHERE id=%s", (uid,))
        if not user:
            raise ValueError("User not found")
        return user

    @staticmethod
    def update(uid, data):
        fields, vals = [], []
        for k in ('name', 'email', 'role'):
            if k in data:
                fields.append(f"{k}=%s")
                vals.append(data[k])
        if 'password' in data:
            pw_hash, salt = UserModel._hash(data['password'])
            fields += ["password_hash=%s", "salt=%s"]
            vals += [pw_hash, salt]
        if not fields:
            raise ValueError("No fields to update")
        vals.append(uid)
        execute_query(f"UPDATE users SET {', '.join(fields)} WHERE id=%s", vals, fetch=False)
        return UserModel.get_by_id(uid)

    @staticmethod
    def delete(uid):
        execute_query("DELETE FROM users WHERE id=%s", (uid,), fetch=False)

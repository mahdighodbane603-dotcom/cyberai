"""Gestion des utilisateurs, mots de passe et sessions (SQLite).

- Mots de passe hachés PBKDF2-HMAC-SHA256 (sel 16 octets, 200 000 iterations)
- Code de verification email : 6 chiffres, expiration 10 min, 5 tentatives max
- Sessions : token aleatoire 32 octets, expiration 7 jours
- Base : data/cyberai.db (creee automatiquement)
"""
import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import time

logger = logging.getLogger("cyberai.auth")

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "cyberai.db")

PBKDF2_ITERATIONS = 200_000
CODE_TTL = 600          # 10 minutes
CODE_MAX_ATTEMPTS = 5
TOKEN_TTL = 7 * 86400   # 7 jours

EMAIL_REGEX = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class AuthError(Exception):
    """Erreur métier d'authentification (message affichable à l'utilisateur)."""


class AuthManager:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_db()

    # ---------- base ----------
    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0,
                    verification_code TEXT,
                    code_expires INTEGER,
                    code_attempts INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                )
            """)
            conn.commit()

    # ---------- hash des mots de passe ----------
    @staticmethod
    def _hash_password(password: str, salt: str = None):
        if salt is None:
            salt = secrets.token_hex(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERATIONS)
        return dk.hex(), salt

    @staticmethod
    def _verify_password(password: str, salt: str, expected_hash: str) -> bool:
        dk, _ = AuthManager._hash_password(password, salt)
        return hmac.compare_digest(dk, expected_hash)

    # ---------- politique de mot de passe ----------
    @staticmethod
    def validate_password_strength(password: str) -> list:
        erreurs = []
        if len(password) < 8:
            erreurs.append("minimum 8 caracteres")
        if not re.search(r"[a-z]", password):
            erreurs.append("1 minuscule requise")
        if not re.search(r"[A-Z]", password):
            erreurs.append("1 majuscule requise")
        if not re.search(r"\d", password):
            erreurs.append("1 chiffre requis")
        if not re.search(r"[^A-Za-z0-9]", password):
            erreurs.append("1 caractere special requis")
        return erreurs

    @staticmethod
    def _generate_code() -> str:
        return f"{secrets.randbelow(1_000_000):06d}"

    # ---------- inscription ----------
    def register(self, email: str, password: str) -> dict:
        email = email.strip().lower()
        if not re.match(EMAIL_REGEX, email):
            raise AuthError("Adresse email invalide")
        erreurs = self.validate_password_strength(password)
        if erreurs:
            raise AuthError("Mot de passe trop faible : " + " ; ".join(erreurs))

        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if row:
                if row["verified"]:
                    raise AuthError("Un compte existe deja avec cet email")
                # Compte en attente de verification -> on regenere un code
                code = self._generate_code()
                conn.execute(
                    "UPDATE users SET verification_code=?, code_expires=?, code_attempts=0 WHERE id=?",
                    (code, now + CODE_TTL, row["id"]),
                )
                conn.commit()
                return {"user_id": row["id"], "nouveau": False, "code": code}

            pwd_hash, salt = self._hash_password(password)
            code = self._generate_code()
            cur = conn.execute(
                "INSERT INTO users (email, password_hash, salt, verified, verification_code, code_expires, created_at) "
                "VALUES (?,?,?,0,?,?,?)",
                (email, pwd_hash, salt, code, now + CODE_TTL, now),
            )
            conn.commit()
            return {"user_id": cur.lastrowid, "nouveau": True, "code": code}

    # ---------- verification email ----------
    def verify_email(self, email: str, code: str) -> bool:
        email = email.strip().lower()
        code = code.strip()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if not row:
                raise AuthError("Aucun compte pour cet email")
            if row["verified"]:
                return True
            if not row["verification_code"] or row["code_expires"] < int(time.time()):
                raise AuthError("Code expire — demande un nouveau code")
            if row["code_attempts"] >= CODE_MAX_ATTEMPTS:
                raise AuthError("Trop de tentatives — demande un nouveau code")
            if not hmac.compare_digest(str(row["verification_code"]), code):
                conn.execute(
                    "UPDATE users SET code_attempts=code_attempts+1 WHERE id=?",
                    (row["id"],),
                )
                conn.commit()
                restantes = CODE_MAX_ATTEMPTS - row["code_attempts"] - 1
                raise AuthError(f"Code incorrect — {max(restantes, 0)} tentative(s) restante(s)")
            conn.execute(
                "UPDATE users SET verified=1, verification_code=NULL, code_expires=NULL, code_attempts=0 WHERE id=?",
                (row["id"],),
            )
            conn.commit()
            return True

    # ---------- renvoi du code ----------
    def resend_code(self, email: str) -> str:
        email = email.strip().lower()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if not row:
                raise AuthError("Aucun compte pour cet email")
            if row["verified"]:
                raise AuthError("Ce compte est deja verifie")
            code = self._generate_code()
            conn.execute(
                "UPDATE users SET verification_code=?, code_expires=?, code_attempts=0 WHERE id=?",
                (code, int(time.time()) + CODE_TTL, row["id"]),
            )
            conn.commit()
            return code

    # ---------- connexion / deconnexion ----------
    def login(self, email: str, password: str) -> str:
        email = email.strip().lower()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if not row or not self._verify_password(password, row["salt"], row["password_hash"]):
                raise AuthError("Email ou mot de passe incorrect")
            if not row["verified"]:
                raise AuthError("Compte non verifie — verifie ton email")
            token = secrets.token_hex(32)
            expires = int(time.time()) + TOKEN_TTL
            conn.execute(
                "INSERT INTO sessions (token, user_id, expires_at) VALUES (?,?,?)",
                (token, row["id"], expires),
            )
            conn.commit()
            return token

    def logout(self, token: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token=?", (token,))
            conn.commit()

    def get_user_by_token(self, token: str):
        if not token:
            return None
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token=? AND s.expires_at>?",
                (token, now),
            ).fetchone()
            return row


auth = AuthManager()
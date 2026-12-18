"""Gestion des utilisateurs, mots de passe et sessions (SQLite).

- Mots de passe hachés PBKDF2-HMAC-SHA256 (sel 16 octets, 200 000 itérations)
- Code de vérification email : 6 chiffres, expiration 10 min, 5 tentatives max
- Reset mot de passe : code 6 chiffres par email, même politique (10 min, 5 essais)
- Sessions : token aléatoire 32 octets, expiration 7 jours
- Base : data/cyberai.db (créée automatiquement)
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

DB_PATH = os.getenv(
    "CYBERAI_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "cyberai.db"),
)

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
            conn.execute("""
                CREATE TABLE IF NOT EXISTS reset_codes (
                    email TEXT PRIMARY KEY,
                    code TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0
                )
            """)
            conn.commit()


    # ---------- envoi email ----------
    # ---------- envoi email ----------
    def _envoyer_email(self, destinataire: str, sujet: str, corps: str, code: str = None) -> None:
        """Envoi via models/email_sender.py (send_verification_code).
        Si code est None, on extrait le code 6 chiffres du corps du message."""
        if code is None:
            import re as _re
            m = _re.search(r"\b(\d{6})\b", corps)
            code = m.group(1) if m else ""
        try:
            from models.email_sender import send_verification_code
            resultat = send_verification_code(destinataire, code)
            if resultat.get("mode") == "smtp":
                logger.info(f"Email envoyé (SMTP) à {destinataire}")
            elif resultat.get("mode") == "error":
                raise AuthError(
                    "Email delivery failed. Check the SMTP provider's authorized IP settings."
                )
            else:
                logger.warning(f"[MODE DEBUG] code {code} pour {destinataire} — voir logs/emails.log")
        except AuthError:
            raise
        except Exception as e:
            logger.error(f"Envoi email échoué : {e} — fallback logs/emails.log")
            try:
                os.makedirs("logs", exist_ok=True)
                with open(os.path.join("logs", "emails.log"), "a", encoding="utf-8") as f:
                    f.write(f"\n--- {sujet} ---\nA: {destinataire}\n{corps}\n")
            except OSError:
                pass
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
            raise AuthError("Email invalide")
        erreurs = self.validate_password_strength(password)
        if erreurs:
            raise AuthError(f"Mot de passe trop faible : {' / '.join(erreurs)}")
        now = int(time.time())
        code = self._generate_code()
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cur.fetchone():
                raise AuthError("Cet email est déjà enregistré")
            pwd_hash, salt = self._hash_password(password)
            cur.execute("""
                INSERT INTO users (email, password_hash, salt, verified, verification_code, code_expires, code_attempts, created_at)
                VALUES (?, ?, ?, 0, ?, ?, 0, ?)
            """, (email, pwd_hash, salt, code, now + CODE_TTL, now))
            conn.commit()
        corps = f"""
CyberAI — Vérification de compte

Votre code de vérification : {code}
(Valable 10 minutes)

Si vous n'avez pas demandé cette inscription, ignorez cet email.
        """
        self._envoyer_email(email, "CyberAI — Vérifiez votre adresse email", corps, code=code)
        return {"ok": True}

    # ---------- vérification du code d'inscription ----------
    def verify(self, email: str, code: str) -> dict:
        email = email.strip().lower()
        if len(code) != 6 or not code.isdigit():
            raise AuthError("Code invalide (6 chiffres requis)")
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT id, email, password_hash, salt, verification_code, code_expires, code_attempts
                FROM users WHERE email = ?
            """, (email,))
            row = cur.fetchone()
            if not row:
                raise AuthError("Email non trouvé")
            if row["verification_code"] != code:
                raise AuthError("Code incorrect")
            if row["code_expires"] and now > row["code_expires"]:
                raise AuthError("Code expiré")
            if row["code_attempts"] >= CODE_MAX_ATTEMPTS:
                raise AuthError("Tentatives max dépassées — réessayez plus tard")
            token = secrets.token_hex(32)
            cur.execute("""
                UPDATE users SET verified = 1, verification_code = NULL, code_expires = NULL, code_attempts = 0
                WHERE id = ?
            """, (row["id"],))
            cur.execute("""
                INSERT INTO sessions (token, user_id, expires_at)
                VALUES (?, ?, ?)
            """, (token, row["id"], now + TOKEN_TTL))
            conn.commit()
        return {"ok": True, "token": token}

    # ---------- renvoyer le code d'inscription ----------
    def resend(self, email: str) -> dict:
        email = email.strip().lower()
        now = int(time.time())
        code = self._generate_code()
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id, email FROM users WHERE email = ?", (email,))
            row = cur.fetchone()
            if not row:
                raise AuthError("Email non trouvé")
            cur.execute("""
                UPDATE users SET verification_code = ?, code_expires = ?, code_attempts = 0
                WHERE id = ?
            """, (code, now + CODE_TTL, row["id"]))
            conn.commit()
        corps = f"""
CyberAI — Vérification de compte

Votre code de vérification : {code}
(Valable 10 minutes)

Si vous n'avez pas demandé cette inscription, ignorez cet email.
        """
        self._envoyer_email(email, "CyberAI — Code de vérification (renvoyé)", corps, code=code)
        return {"ok": True}

    # ---------- connexion ----------
    def login(self, email: str, password: str) -> dict:
        email = email.strip().lower()
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT id, email, password_hash, salt, verified
                FROM users WHERE email = ?
            """, (email,))
            row = cur.fetchone()
            if not row:
                raise AuthError("Email ou mot de passe incorrect")
            if not self._verify_password(password, row["salt"], row["password_hash"]):
                raise AuthError("Email ou mot de passe incorrect")
            if not row["verified"]:
                raise AuthError("Compte non vérifié — veuillez vérifier votre email")
            # Nettoyer les sessions expirées
            cur.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            # Créer nouvelle session
            token = secrets.token_hex(32)
            cur.execute("""
                INSERT INTO sessions (token, user_id, expires_at)
                VALUES (?, ?, ?)
            """, (token, row["id"], now + TOKEN_TTL))
            conn.commit()
        return {"ok": True, "token": token, "email": row["email"]}

    # ---------- déconnexion ----------
    def logout(self, token: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()

    # ---------- valider un token (pour get_current_user) ----------
    def valider_token(self, token: str) -> dict:
        """Renvoie le dict user {id, email, verifie} ou None si invalide/expiré."""
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.cursor()
            # Nettoyer les sessions expirées
            cur.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            cur.execute("""
                SELECT u.id, u.email, u.verified
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token = ? AND s.expires_at > ?
            """, (token, now))
            row = cur.fetchone()
            if not row:
                return None
            return {"id": row["id"], "email": row["email"], "verifie": bool(row["verified"])}

    # ---------- FORGOT PASSWORD : étape 1 (envoyer code) ----------
    def demande_reset(self, email: str) -> dict:
        """Envoie un code de réinitialisation par email.
        Ne révèle pas si l'email existe (UX sécurité)."""
        email = email.strip().lower()
        now = int(time.time())
        code = self._generate_code()
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cur.fetchone():
                # Utilisateur existe : insère/met à jour le code
                cur.execute("""
                    INSERT INTO reset_codes (email, code, expires_at, attempts)
                    VALUES (?, ?, ?, 0)
                    ON CONFLICT(email) DO UPDATE SET
                        code = excluded.code,
                        expires_at = excluded.expires_at,
                        attempts = 0
                """, (email, code, now + CODE_TTL))
                conn.commit()
                corps = f"""
CyberAI — Réinitialisation du mot de passe

Votre code de réinitialisation : {code}
(Valable 10 minutes, 5 tentatives max)

Si vous n'avez pas demandé cette réinitialisation, ignorez cet email.
                """
                try:
                    self._envoyer_email(email, "CyberAI — Réinitialisation du mot de passe", corps, code=code)
                except AuthError as e:
                    # Keep the response indistinguishable from an unknown email.
                    logger.error("Password reset email delivery failed: %s", e)
        return {"ok": True}

    # ---------- FORGOT PASSWORD : étape 2 (confirmer code + nouveau mot de passe) ----------
    def confirmer_reset(self, email: str, code: str, new_password: str) -> dict:
        """Vérifie le code, change le mot de passe, invalide toutes les sessions de cet email."""
        email = email.strip().lower()
        if len(code) != 6 or not code.isdigit():
            raise AuthError("Code invalide (6 chiffres requis)")
        erreurs = self.validate_password_strength(new_password)
        if erreurs:
            raise AuthError(f"Nouveau mot de passe trop faible : {' / '.join(erreurs)}")
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT code, expires_at, attempts FROM reset_codes WHERE email = ?", (email,))
            row = cur.fetchone()
            if not row:
                raise AuthError("Code de réinitialisation non trouvé ou expiré")
            if row["code"] != code:
                raise AuthError("Code incorrect")
            if row["expires_at"] and now > row["expires_at"]:
                raise AuthError("Code expiré")
            if row["attempts"] >= CODE_MAX_ATTEMPTS:
                raise AuthError("Tentatives max dépassées — demandez un nouveau code")
            # Mettre à jour le mot de passe
            pwd_hash, salt = self._hash_password(new_password)
            cur.execute("""
                UPDATE users SET password_hash = ?, salt = ?, verified = 1
                WHERE email = ?
            """, (pwd_hash, salt, email))
            # Supprimer le code de reset
            cur.execute("DELETE FROM reset_codes WHERE email = ?", (email,))
            # Invalider toutes les sessions de cet utilisateur (sécurité)
            cur.execute("""
                DELETE FROM sessions WHERE user_id IN (
                    SELECT id FROM users WHERE email = ?
                )
            """, (email,))
            conn.commit()
        return {"ok": True}

    # ---------- utilitaires ----------
    def get_user_by_id(self, user_id: int) -> dict:
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT id, email, verified FROM users WHERE id = ?", (user_id,))
            row = cur.fetchone()
            if not row:
                return None
            return {"id": row["id"], "email": row["email"], "verifie": bool(row["verified"])}

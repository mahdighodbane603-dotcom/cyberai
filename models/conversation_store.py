"""Stockage des conversations (SQLite) — isolation par utilisateur.

Schéma : conversations(user_id) + messages(conversation_id)
Compatible avec une base existante : ajoute la colonne user_id
automatiquement si elle manque (migration sans perte de données).
"""
import os
import sqlite3
import time
import uuid
from typing import Dict, List, Optional

DB_PATH = os.getenv(
    "CYBERAI_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "cyberai.db"),
)


class ConversationStore:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL DEFAULT '',
                    titre TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
            """)
            conn.commit()
            # Migration : ajouter user_id si la table existait déjà sans la colonne
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(conversations)")]
            if "user_id" not in cols:
                conn.execute("ALTER TABLE conversations ADD COLUMN user_id TEXT NOT NULL DEFAULT ''")
                conn.commit()

    # ---------- création ----------
    def creer(self, titre: str = "Nouvelle conversation", user_id: str = "") -> str:
        cid = uuid.uuid4().hex[:12]
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO conversations (id, user_id, titre, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (cid, str(user_id), titre, now, now),
            )
            conn.commit()
        return cid

    # ---------- listing (filtré par propriétaire) ----------
    def lister(self, user_id: str = "") -> List[Dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, titre, updated_at FROM conversations WHERE user_id = ? ORDER BY updated_at DESC",
                (str(user_id),),
            ).fetchall()
        return [{"id": r["id"], "titre": r["titre"], "updated_at": r["updated_at"]} for r in rows]

    # ---------- récupération ----------
    def get(self, cid: str) -> Optional[Dict]:
        with self._connect() as conn:
            conv = conn.execute(
                "SELECT id, user_id, titre, created_at, updated_at FROM conversations WHERE id = ?",
                (cid,),
            ).fetchone()
            if not conv:
                return None
            msgs = conn.execute(
                "SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY id ASC",
                (cid,),
            ).fetchall()
        return {
            "id": conv["id"],
            "user_id": conv["user_id"],
            "titre": conv["titre"],
            "created_at": conv["created_at"],
            "updated_at": conv["updated_at"],
            "messages": [{"role": m["role"], "content": m["content"]} for m in msgs],
        }

    # ---------- ajout de message ----------
    def ajouter_message(self, cid: str, role: str, contenu: str) -> bool:
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO messages (conversation_id, role, content, created_at) VALUES (?, ?, ?, ?)",
                (cid, role, contenu, now),
            )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE id = ?", (now, cid))
            conn.commit()
        return bool(cur.rowcount)

    def historique_llm(self, cid: str, max_messages: int = 8) -> List[Dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY id DESC LIMIT ?",
                (cid, max_messages),
            ).fetchall()
        return [{"role": r["role"], "content": r["content"]} for r in reversed(rows)]

    # ---------- suppression ----------
    def supprimer(self, cid: str) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM messages WHERE conversation_id = ?", (cid,))
            cur = conn.execute("DELETE FROM conversations WHERE id = ?", (cid,))
            conn.commit()
        return bool(cur.rowcount)

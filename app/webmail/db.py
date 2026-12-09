"""Accès SQLite : une connexion par requête, schéma idempotent, données de démo."""

import sqlite3

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS emails (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id            INTEGER NOT NULL REFERENCES users(id),
    recipient_id         INTEGER NOT NULL REFERENCES users(id),
    subject              TEXT NOT NULL,
    body                 TEXT NOT NULL,
    created_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    is_read              INTEGER NOT NULL DEFAULT 0,
    -- Suppression "logique" côté expéditeur / destinataire : chacun gère sa boîte.
    deleted_by_sender    INTEGER NOT NULL DEFAULT 0,
    deleted_by_recipient INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_emails_recipient ON emails(recipient_id);
CREATE INDEX IF NOT EXISTS idx_emails_sender ON emails(sender_id);
"""

SEED_USERS = [("alice", 0), ("bob", 0), ("admin", 1)]

SEED_EMAILS = [
    ("bob", "alice", "Réunion projet", "Salut Alice, on fait le point demain à 10h ?"),
    ("admin", "alice", "Bienvenue", "Bienvenue sur le Webmail sécurisé."),
    ("alice", "bob", "Re: Réunion projet", "OK pour 10h, j'apporte le rapport."),
    ("admin", "bob", "Bienvenue", "Bienvenue sur le Webmail sécurisé."),
    ("bob", "admin", "Accès VPN", "Bonjour, pourrais-tu réinitialiser mon accès VPN ?"),
]


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"], timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(app) -> None:
    """Crée le schéma et seed les utilisateurs si la base est vide."""
    from .auth import hash_password  # import local : évite un import circulaire

    with app.app_context():
        conn = get_db()
        # WAL : lectures concurrentes pendant une écriture (Gunicorn en threads).
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            seed_password = app.config.get("SEED_PASSWORD")
            if not seed_password:
                raise RuntimeError("SEED_PASSWORD doit être défini pour créer les comptes de démo.")
            pw_hash = hash_password(seed_password)
            conn.executemany(
                "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
                [(name, pw_hash, admin) for name, admin in SEED_USERS],
            )
            ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
            conn.executemany(
                "INSERT INTO emails (sender_id, recipient_id, subject, body) VALUES (?, ?, ?, ?)",
                [(ids[s], ids[r], subj, body) for s, r, subj, body in SEED_EMAILS],
            )
        conn.commit()
        close_db()

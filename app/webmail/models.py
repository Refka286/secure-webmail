"""Requêtes SQL de l'application.

Règle : TOUTES les requêtes sont paramétrées (placeholders `?`), jamais de concaténation
ni de f-string avec une donnée utilisateur. C'est ce que vérifient Semgrep et Bandit.
Chaque requête sur les mails est filtrée par l'utilisateur connecté (pas d'IDOR).
"""

from .db import get_db


def get_user_by_id(user_id):
    return get_db().execute(
        "SELECT id, username, is_admin FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def get_user_by_username(username):
    return get_db().execute(
        "SELECT id, username, password_hash, is_admin FROM users WHERE username = ?", (username,)
    ).fetchone()


def update_password_hash(user_id, pw_hash):
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, user_id))
    db.commit()


def list_other_users(user_id):
    return get_db().execute(
        "SELECT id, username FROM users WHERE id != ? ORDER BY username", (user_id,)
    ).fetchall()


def inbox(user_id):
    return get_db().execute(
        """
            SELECT e.id, e.subject, e.body, e.created_at, e.is_read, e.sender_id, e.recipient_id,
                   s.username AS sender, r.username AS recipient
            FROM emails e
            JOIN users s ON s.id = e.sender_id
            JOIN users r ON r.id = e.recipient_id
            WHERE e.recipient_id = ? AND e.deleted_by_recipient = 0
            ORDER BY e.created_at DESC, e.id DESC
            """,
        (user_id,),
    ).fetchall()


def sent(user_id):
    return get_db().execute(
        """
            SELECT e.id, e.subject, e.body, e.created_at, e.is_read, e.sender_id, e.recipient_id,
                   s.username AS sender, r.username AS recipient
            FROM emails e
            JOIN users s ON s.id = e.sender_id
            JOIN users r ON r.id = e.recipient_id
            WHERE e.sender_id = ? AND e.deleted_by_sender = 0
            ORDER BY e.created_at DESC, e.id DESC
            """,
        (user_id,),
    ).fetchall()


def get_email_for_user(email_id, user_id):
    """Renvoie le mail seulement si l'utilisateur en est l'expéditeur ou le destinataire."""
    return get_db().execute(
        """
            SELECT e.id, e.subject, e.body, e.created_at, e.is_read, e.sender_id, e.recipient_id,
                   s.username AS sender, r.username AS recipient
            FROM emails e
            JOIN users s ON s.id = e.sender_id
            JOIN users r ON r.id = e.recipient_id
            WHERE e.id = ?
              AND ((e.recipient_id = ? AND e.deleted_by_recipient = 0)
                OR (e.sender_id = ? AND e.deleted_by_sender = 0))
            """,
        (email_id, user_id, user_id),
    ).fetchone()


def mark_read(email_id, user_id):
    db = get_db()
    db.execute(
        "UPDATE emails SET is_read = 1 WHERE id = ? AND recipient_id = ?", (email_id, user_id)
    )
    db.commit()


def send_email(sender_id, recipient_id, subject, body):
    db = get_db()
    db.execute(
        "INSERT INTO emails (sender_id, recipient_id, subject, body) VALUES (?, ?, ?, ?)",
        (sender_id, recipient_id, subject, body),
    )
    db.commit()


def delete_email_for_user(email_id, user_id):
    """Supprime le mail de la boîte de l'utilisateur. Renvoie False s'il ne lui appartient pas."""
    db = get_db()
    cur1 = db.execute(
        "UPDATE emails SET deleted_by_recipient = 1 WHERE id = ? AND recipient_id = ?",
        (email_id, user_id),
    )
    cur2 = db.execute(
        "UPDATE emails SET deleted_by_sender = 1 WHERE id = ? AND sender_id = ?",
        (email_id, user_id),
    )
    db.commit()
    return (cur1.rowcount + cur2.rowcount) > 0


def _like_pattern(term):
    # Échappe les jokers LIKE pour que "%" ou "_" soient cherchés littéralement.
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def search_emails(user_id, term):
    """Recherche dans les mails REÇUS de l'utilisateur (sujet ou corps).

    Requête paramétrée : la démo 1 remplace volontairement ce code par une f-string
    pour introduire une injection SQL que le pipeline doit détecter et bloquer.
    """
    # DÉMO 1 — CODE VULNÉRABLE (injection SQL, CWE-89) : l'entrée utilisateur `term` est
    # concaténée dans la requête au lieu d'être passée en paramètre. Ex. : ' OR 1=1 --
    return get_db().execute(f"""
        SELECT e.id, e.subject, e.body, e.created_at, e.is_read, e.sender_id, e.recipient_id,
               s.username AS sender, r.username AS recipient
        FROM emails e
        JOIN users s ON s.id = e.sender_id
        JOIN users r ON r.id = e.recipient_id
        WHERE e.recipient_id = {user_id} AND e.deleted_by_recipient = 0
          AND (e.subject LIKE '%{term}%' OR e.body LIKE '%{term}%')
        ORDER BY e.created_at DESC, e.id DESC
        """).fetchall()

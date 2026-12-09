"""Démo 1 : remplace la requête paramétrée de la recherche par une f-string (injection SQL).

Usage : python scripts/demo/inject_sqli.py app/webmail/models.py
Appelé par scripts/demo-sqli.ps1 ; ne jamais utiliser hors démonstration.
"""

import sys
from pathlib import Path

SAFE_START = "    pattern = _like_pattern(term)\n"
SAFE_END = "        (user_id, pattern, pattern),\n    ).fetchall()\n"

VULNERABLE = '''    # DÉMO 1 — CODE VULNÉRABLE (injection SQL, CWE-89) : l'entrée utilisateur `term` est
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
'''


def main(path: str) -> None:
    file = Path(path)
    src = file.read_text(encoding="utf-8")
    start = src.index(SAFE_START)
    end = src.index(SAFE_END, start) + len(SAFE_END)
    file.write_text(src[:start] + VULNERABLE + src[end:], encoding="utf-8", newline="\n")
    print(f"injection SQL introduite dans {file}")


if __name__ == "__main__":
    main(sys.argv[1])

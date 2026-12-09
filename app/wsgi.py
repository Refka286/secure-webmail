"""Point d'entrée WSGI utilisé par Gunicorn : `gunicorn -c gunicorn.conf.py wsgi:app`."""

from webmail import create_app

app = create_app()

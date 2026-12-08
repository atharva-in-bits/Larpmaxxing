"""Production entry point (used by gunicorn on Render).

    gunicorn wsgi:app
"""
from app import create_app, seed_if_empty

app = create_app()
seed_if_empty()

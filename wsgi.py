"""Entry point for gunicorn:  gunicorn --bind 127.0.0.1:3019 wsgi:app"""
from app import create_app

app = create_app()

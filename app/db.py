"""Database helpers. Every query uses ? placeholders (parameterized SQL).

Why this stops SQL injection: the SQL text and the user's data travel to SQLite
separately. SQLite compiles the SQL first, then binds the data as plain values,
so a username like  ' OR '1'='1  is just a strange string, never SQL code.
There is no f-string or + building of SQL anywhere in this project.
"""
import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = Path(__file__).resolve().parent.parent / "schema.sql"


def get_db():
    """One connection per request, stored on flask.g."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row  # rows behave like dicts: row["username"]
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA.read_text())  # fixed file we wrote, no user input
    conn.commit()


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return get_db().execute(sql, params).fetchall()


def execute(sql, params=()):
    conn = get_db()
    cur = conn.execute(sql, params)
    conn.commit()
    return cur

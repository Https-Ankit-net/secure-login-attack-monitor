#!/usr/bin/env bash
# One-time setup: venv, packages, .env with a fresh SECRET_KEY, database.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
if [ ! -f .env ]; then
  key=$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')
  sed "s|^SECRET_KEY=.*|SECRET_KEY=$key|" .env.example > .env
  chmod 600 .env
  echo "Wrote .env with a new random SECRET_KEY."
fi
.venv/bin/python -c 'from app import create_app; create_app()' && echo "Database ready."

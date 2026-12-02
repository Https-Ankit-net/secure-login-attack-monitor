#!/usr/bin/env bash
# Creates the demo admin and demo user with random strong passwords and
# writes them ONLY to the gitignored .env.demo (mode 600).
set -euo pipefail
export FLASK_SKIP_DOTENV=1
cd "$(dirname "$0")/.."
if [ -f .env.demo ]; then echo ".env.demo already exists; not overwriting."; exit 0; fi
gen() { .venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(18))'; }
admin_pw=$(gen); user_pw=$(gen)
printf '%s\n%s\n' "$admin_pw" "$admin_pw" | .venv/bin/flask --app app create-admin --username admin >/dev/null 2>&1
printf '%s\n%s\n' "$user_pw" "$user_pw" | .venv/bin/flask --app app create-user --username demo >/dev/null 2>&1
umask 077
cat > .env.demo <<EOT
# Demo logins for http://127.0.0.1:3019 (local only, never commit)
ADMIN_USERNAME=admin
ADMIN_PASSWORD=$admin_pw
USER_USERNAME=demo
USER_PASSWORD=$user_pw
EOT
echo "Created admin + demo. Passwords are in .env.demo"

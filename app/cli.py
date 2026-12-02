"""Command-line tools. Admins can only be made here, never through the website.

    flask --app app create-admin            (asks for the username and password)
    flask --app app create-user             (a normal account, for demos)
"""
import click

from .auth import create_user
from .security import USERNAME_RE, password_problem


def _make(username, password, role):
    if not USERNAME_RE.match(username):
        raise click.ClickException("Username must be 3 to 30 letters, digits or underscores.")
    problem = password_problem(password, username)
    if problem:
        raise click.ClickException(problem)
    if create_user(username, password, role) is None:
        raise click.ClickException(f"User {username!r} already exists.")
    click.echo(f"Created {role} {username!r}.")


def register(app):
    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.password_option()  # hidden input, asked twice
    def create_admin(username, password):
        """Create an administrator account."""
        _make(username, password, "admin")

    @app.cli.command("create-user")
    @click.option("--username", prompt=True)
    @click.password_option()
    def create_normal_user(username, password):
        """Create a normal user account."""
        _make(username, password, "user")

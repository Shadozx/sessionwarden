# sessionwarden

Password and session authentication shared between applications: login, refresh tokens with
rotation, sessions, logout and password change. Endpoints, rate limits and error responses stay
in the application; the library provides the logic behind them.

Status: in development.

## Installation

The library is installed from a git tag with uv:

```toml
[project]
dependencies = [
    "sessionwarden[sqlalchemy]~=0.1.0",
]

[tool.uv.sources]
sessionwarden = { git = "https://github.com/Shadozx/sessionwarden", tag = "v0.1.0" }
```

The `sqlalchemy` extra installs SQLAlchemy for the models and repositories in
`sessionwarden.sqlalchemy`. The core works without it.

## Imports

The core is re-exported from the package root:

```python
from sessionwarden import InvalidToken, SessionRevocationReason
```

The SQLAlchemy integration is imported from `sessionwarden.sqlalchemy`, so importing
`sessionwarden` never loads SQLAlchemy.

## Development

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```

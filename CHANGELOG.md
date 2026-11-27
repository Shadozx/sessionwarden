# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the API.

Three kinds of change get a section of their own in every entry, since an application has to
act on them before it upgrades:

- **Migration:** any change to the schema the mixins add, with the SQL for Postgres. The
  application writes its migration from it.
- **Sessions and passwords:** any change that tokens already issued or passwords already stored
  would feel, with nothing failing at startup: the format of access or refresh tokens, how
  refresh secrets are derived, how passwords are normalized, the default Argon2 parameters, or
  how email fingerprints are made. Such a change can sign every user out, stop stored passwords
  from matching, rehash every password at its next login, or make fingerprints in new logs
  differ from those in older ones.
- **Log events:** any change to the name, level or fields of a log event, which the
  application's alerts and dashboards may match on.

New changes go under Unreleased as they are made; a release renames that heading to its
version.

## [Unreleased]

## [0.1.0] - 2026-11-28

The first release. The [README](README.md) describes the API, the requirements and the security
model.

### Added

- `AuthService`: password login, `start_session` for any other way of signing in, refresh with
  rotation, reuse detection and a grace window, logout, password change, listing and revoking
  sessions, and `resolve_access_token` for protected endpoints; `hash_new_password` and
  `ensure_email_available` for registration.
- `AuthConfig`, checked once when it is created.
- `Argon2Hasher`: Argon2id in a worker pool with a bounded queue, with Unicode normalization of
  passwords and rehashing at login.
- `UserAuthMixin` and `UserSessionMixin` for the application's own SQLAlchemy models,
  `build_auth_service`, which checks those models, and `revoked_reason_check()` for a session
  model with `__table_args__` of its own.
- Errors derived from `AuthError`, and the helpers an application's schemas use:
  `normalize_email`, `is_supported_email`, `password_length`, `MAX_PASSWORD_LENGTH`,
  `has_invalid_password_characters`.
- Log events through structlog, listed in the README.

### Schema

The schema for an application with an integer user key named `id` and a session link named
`user_id`. Those two columns, the foreign key and the index are the application's own, with any
name and type; everything else comes from the mixins.

```sql
CREATE TYPE sessionrevocationreason AS ENUM (
    'LOGOUT', 'REUSE_DETECTED', 'REVOKED_BY_USER', 'PASSWORD_CHANGED'
);

CREATE TABLE users (
    id SERIAL NOT NULL,  -- the application's
    email VARCHAR(255) NOT NULL,
    hashed_password VARCHAR(255) NOT NULL,
    password_changed_at TIMESTAMP WITH TIME ZONE NOT NULL,
    password_version INTEGER NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (email)
);

CREATE TABLE user_sessions (
    user_id INTEGER NOT NULL,  -- the application's
    id UUID NOT NULL,
    refresh_token_hash VARCHAR(64) NOT NULL,
    previous_refresh_token_hash VARCHAR(64),
    refresh_generation INTEGER NOT NULL,
    rotated_at TIMESTAMP WITH TIME ZONE,
    user_agent VARCHAR(512),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_used_at TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE,
    revoked_reason sessionrevocationreason,
    PRIMARY KEY (id),
    CONSTRAINT check_user_session_revoked_reason_matches_revoked_at
        CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    -- the application's
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- the application's: any index that starts with the owner column
CREATE INDEX ix_user_sessions_user_id ON user_sessions (user_id);
```

[Unreleased]: https://github.com/Shadozx/sessionwarden/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Shadozx/sessionwarden/releases/tag/v0.1.0

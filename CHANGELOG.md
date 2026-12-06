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

## [0.2.1] - 2026-12-06

### Changed

- `AuthConfig` refuses a `session_idle_ttl` under one second (`MIN_SESSION_IDLE_TTL`, exported
  from `sessionwarden`). With a shorter one, access tokens expired as they were issued and no
  session could be refreshed, so no working configuration is turned down.

### Fixed

- `Argon2Hasher` takes a waiting hash out of its queue however its caller goes away. Before,
  only a cancelled call left at once; a coroutine closed while it waited, as at shutdown, kept
  its place and its password until a worker reached it.

### Documentation

- The README advises clients to refresh when a request gets 401 or once `exp` has passed, not a
  fixed time before it: near the end of a session, access tokens get shorter.
- The README notes that a login against a stored hash that cannot be parsed needs a place in
  the hasher queue for its dummy check, and fails with `AuthServiceBusy` when the queue is full.

### Migration

None: the schema of 0.1.0 stands.

### Sessions and passwords

No change.

### Log events

No change.

## [0.2.0] - 2026-12-06

### Changed

These break an application written for 0.1.0; each says what to do.

- A method that writes refuses with `ValueError` to start while the application's session holds
  added, deleted or changed objects not yet flushed, since the service commits or rolls back
  and would take them along. Commit or roll back your own changes before such a call. A
  `UnitOfWork` of your own needs the new `has_pending_changes()` method. Changes already flushed
  and Core statements are past this check; the README describes it under Transactions.
- `start_session` no longer commits: commit once the rest of your sign-in work is done.
- Limits are named `MAX_` or `MIN_` first: `sessionwarden.emails.EMAIL_MAX_LENGTH` is
  `MAX_EMAIL_LENGTH`, `sessionwarden.protocols.USER_AGENT_MAX_LENGTH` is
  `MAX_USER_AGENT_LENGTH`, and `sessionwarden.sqlalchemy.models.HASHED_PASSWORD_MAX_LENGTH` is
  `MAX_HASHED_PASSWORD_LENGTH`. `sessionwarden.sqlalchemy.models.EMAIL_MAX_LENGTH` is gone;
  import `MAX_EMAIL_LENGTH` from `sessionwarden`.
- `AuthConfig` refuses an `access_token_ttl` under one second and a `refresh_reuse_grace` over
  five minutes (`MIN_ACCESS_TOKEN_TTL`, `MAX_REFRESH_REUSE_GRACE`).
- `build_auth_service` refuses models that inherit another mapped model, a nullable owner column
  on the session model, and an owner column whose every index is partial.
- `get_user_sessions` refuses an `offset` over `MAX_SESSION_PAGE_OFFSET` (10 000) with
  `ValueError`. Bound the query parameter in your schema with it, or a larger offset becomes an
  error rather than an empty page.
- `has_invalid_password_characters` raises `ValueError` for a string longer than
  `MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION` (4096) rather than scanning it. A schema that
  checks the length first never sees it.
- `Argon2Hasher.shutdown()` fails the hashes still waiting for a thread with `RuntimeError` and
  waits for the running ones; before, it ran the waiting ones too.

### Added

- Constants for schemas, exported from `sessionwarden`: `MAX_ACCESS_TOKEN_LENGTH`,
  `MAX_EMAIL_LENGTH`, `MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION`, `MAX_REFRESH_REUSE_GRACE`,
  `MAX_REFRESH_TOKEN_LENGTH`, `MAX_SESSION_PAGE_OFFSET`, `MIN_ACCESS_TOKEN_TTL`,
  `MIN_PASSWORD_LENGTH_FLOOR`.
- Models with relationships loaded by `lazy="joined"`: the row locks name their own table, and
  every query applies `unique()`.
- Wider dependency ranges: each lower bound is the oldest release the tests pass on, and CI
  tests both ends of each range.

### Fixed

- A call turned down before it reaches the database, for a bad argument or token, no longer
  rolls back the application's session, which expired every object the application had loaded.
- The row locks of users and sessions are `FOR NO KEY UPDATE`, so an insert of the application
  that refers to a locked user no longer waits for the lock to end.
- `Argon2Hasher` keeps the hashes that wait for a thread in a queue of its own: a request
  dropped while it waits leaves the queue at once, with its password, instead of holding a
  place in the pool's queue until its turn came.
- A stored hash that cannot be parsed costs the time of a real check, so a quick answer no
  longer tells which account holds it.
- `is_supported_email` rejects an address longer than the column (255), which could be neither
  stored nor looked up.
- An access token far longer than any the library issues is turned down before it is decoded.
- `Result.tuples`, deprecated in SQLAlchemy 2.1, is no longer used.

### Migration

None: the schema of 0.1.0 stands.

### Sessions and passwords

- An access token expires no later than its session. A refresh that would leave the session
  under a second is turned down as an expired session.
- A `refresh_reuse_grace` of zero turns the grace off: the previous refresh token no longer
  counts even at the instant of the rotation.
- Email fingerprints are unchanged. An address that holds a lone surrogate now gets one, where
  it raised `UnicodeEncodeError` before.
- Password normalization and the default Argon2 parameters are unchanged.

### Log events

No event changes its name, level or fields. `refresh_token_rejected_session_not_found` is also
logged for a session deleted while a refresh waited for its lock, and
`refresh_token_rejected_session_expired` for a refresh that would leave the session under a
second.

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

[Unreleased]: https://github.com/Shadozx/sessionwarden/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Shadozx/sessionwarden/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Shadozx/sessionwarden/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Shadozx/sessionwarden/releases/tag/v0.1.0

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

## Usage

The example is a FastAPI application, but nothing in the library depends on FastAPI.

The library has two independent parts: sessions (start one, refresh it, end it, revoke it,
check an access token) and password login on top of them. Password login ends in
`start_session`, and so does any other way of signing in the application adds later.

### Models

The application owns its tables. It declares the user key, with any name and type, and the
link from a session to its user; the mixins add only the authentication columns.

```python
from sessionwarden.sqlalchemy import UserAuthMixin, UserSessionMixin


class User(Base, UserAuthMixin):  # adds email, hashed_password, password_version...
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)


class UserSession(Base, UserSessionMixin):  # adds secrets, lifetimes, revocation
    __tablename__ = "user_sessions"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
```

The library finds the user key and the session's link to the user through SQLAlchemy, so it
requires neither `id` nor `user_id` as names. Migrations stay with the application; the
columns the mixins add are listed under [Schema](#schema).

`UserSessionMixin` declares `__table_args__` for its check constraint. A session model that
declares its own `__table_args__` replaces it and loses the check, so it lists the check
again; `build_auth_service` refuses to start without it:

```python
from sessionwarden.sqlalchemy import revoked_reason_check


class UserSession(Base, UserSessionMixin):
    __tablename__ = "user_sessions"
    __table_args__ = (
        Index("ix_user_sessions_user_id_expires_at", "user_id", "expires_at"),
        revoked_reason_check(),
    )

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
```

Without `__table_args__` of its own, the index on the foreign key goes on the column itself,
with `index=True`, as above.

`__table_args__` from several mixins are not merged: only the first in the class's method
resolution order applies. A session model built on another mixin that declares
`__table_args__` declares its own and lists everything there, `revoked_reason_check()`
included.

### Configuration, once at startup

The library reads no environment variables; the application passes its own settings.

```python
from sessionwarden import Argon2Hasher, AuthConfig

auth_config = AuthConfig(
    secret_key=settings.SECRET_KEY,
    refresh_hmac_key=settings.REFRESH_HMAC_KEY,
    refresh_secret_key=settings.REFRESH_SECRET_KEY,
    email_fingerprint_key=settings.EMAIL_FINGERPRINT_KEY,
    issuer=settings.JWT_ISSUER,
    audience=settings.JWT_AUDIENCE,
    access_token_ttl=timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    session_idle_ttl=timedelta(days=settings.SESSION_IDLE_DAYS),
    session_max_ttl=timedelta(days=settings.SESSION_MAX_DAYS),
    refresh_reuse_grace=timedelta(seconds=settings.REFRESH_TOKEN_REUSE_GRACE_SECONDS),
)

# One hasher for the whole application: it owns a worker pool. Call shutdown() on exit.
password_hasher = Argon2Hasher(
    concurrency=settings.PASSWORD_HASH_CONCURRENCY,
    max_queue=settings.PASSWORD_HASH_MAX_QUEUE,
)
```

### The service, per request

The service works in the request's database session, which must be created with
`expire_on_commit=False`: the service reads model fields after committing, and an async session
cannot reload an expired field.

```python
from sessionwarden import AuthService
from sessionwarden.sqlalchemy import build_auth_service

session_factory = async_sessionmaker(engine, expire_on_commit=False)

AppAuthService = AuthService[User, UserSession, int]


def get_auth_service(db_session: AsyncSession = Depends(get_session)) -> AppAuthService:
    return build_auth_service(
        db_session,
        user_model=User,
        session_model=UserSession,
        config=auth_config,
        password_hasher=password_hasher,
    )
```

The type parameters are the application's user model, session model and user key type. With
them, `resolve_access_token` returns the application's own `User` and `UserSession` to the type
checker, and the methods that take a user key expect an `int`. A bare `AuthService` works too,
with `Any` in their place.

`build_auth_service` checks the models on its first call and raises `ValueError`, naming the
model and the field, if:
- a model does not inherit its mixin or is not mapped;
- the user key is not a single column;
- the session has no foreign key to the user key, or more than one;
- a foreign key of the session table cannot be resolved;
- no index on the session table starts with the owner column;
- the session model has lost the check constraint of `UserSessionMixin`;
- the database session expires on commit.

The result of the model checks is kept for models that pass, so every later call costs no
inspection; models that fail are checked, and fail, on every call.

### Endpoints stay thin

Schemas, rate limits, response headers and error formats belong to the application.

```python
@router.post("/login")
async def login(
    data: UserLogin, request: Request, auth: AppAuthService = Depends(get_auth_service)
):
    pair = await auth.authenticate(
        data.email, data.password, user_agent=request.headers.get("user-agent")
    )
    return TokenResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        expires_in=pair.expires_in,
    )


@router.post("/refresh")
async def refresh(data: RefreshRequest, auth: AppAuthService = Depends(get_auth_service)):
    pair = await auth.refresh(data.refresh_token)
    return TokenResponse(...)


@router.post("/logout", status_code=204)
async def logout(data: RefreshRequest, auth: AppAuthService = Depends(get_auth_service)):
    await auth.logout(data.refresh_token)
```

### Protected endpoints

The HTTP part, reading the `Authorization` header, stays in the application. The library
checks the token: signature, expiry, issuer and audience, the session it names, and that the
session belongs to the token's user. It returns the application's own `User` and `UserSession`.

```python
async def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(HTTPBearer(auto_error=False)),
    auth: AppAuthService = Depends(get_auth_service),
) -> AuthContext:
    if credentials is None:
        raise AuthenticationException("Authorization header missing")
    user, user_session = await auth.resolve_access_token(credentials.credentials)
    return AuthContext(user=user, user_session=user_session)
```

### Errors

The library raises its own errors and never formats a response. The application maps them to
its own, in one exception handler, so endpoints need no `try`/`except`:

| Library error | Raised when |
|---|---|
| `InvalidCredentials` | login with an unknown or unsupported email, a wrong password, or a password no user can have set (too long, or one Argon2 cannot take) |
| `CurrentPasswordIncorrect` | password change with a wrong current password |
| `PasswordTooShort` | a new password is shorter than `min_password_length`; carries `min_length` |
| `PasswordTooLong` | a new password is longer than `MAX_PASSWORD_LENGTH`; carries `max_length` |
| `PasswordInvalidCharacters` | a new password holds a character its owner could not see or type again: a control character, an invisible one, a private use or unassigned code point |
| `InvalidToken` | any rejected refresh or access token; the reason goes to the log only |
| `UserNotFound` | the user behind a valid request no longer exists |
| `SessionNotFound` | revoking a session that does not exist, belongs to another user or is no longer active |
| `EmailAlreadyRegistered` | `ensure_email_available` finds the email taken |
| `AuthServiceBusy` | the password hasher queue is full; carries `pending_count`; a good fit for 503 with `Retry-After` |

All of them derive from `AuthError`. `ValueError` is not among them: it means the application
called the library wrongly, not that a client sent something wrong. `AuthConfig` and
`build_auth_service` raise it at startup, `get_user_sessions` for a `limit` or `offset` out of
range, and `ensure_email_available` for an address the registration schema should have turned
down. An exception handler for `AuthError` leaves it to the application's handler for
unexpected errors.

### Password change, sessions, registration

```python
await auth.change_password(
    user.id, current_password=data.current_password, new_password=data.new_password
)

# Active sessions, for a "where you are signed in" screen; the application marks the current one
page = await auth.get_user_sessions(user.id, limit=limit, offset=offset)
items = [to_response(s, is_current=s.id == context.user_session.id) for s in page.items]

await auth.revoke_session(user.id, session_id)
await auth.revoke_other_sessions(user.id, current_session_id=context.user_session.id)
# Every session, the current one included: "sign out everywhere", or a blocked account
await auth.revoke_all_sessions(user.id)
```

A password change revokes every session of the user, the current one included.

Registration stays in the application, since it creates the application's own rows. It takes
two things from the library: `await auth.ensure_email_available(email)` and
`await auth.hash_new_password(password)`. The second checks a new password the same way as a
password change and raises `PasswordTooShort`, `PasswordTooLong` or
`PasswordInvalidCharacters`; calling `password_hasher.hash` directly would skip the checks.
The registration schema turns down an
address `is_supported_email` does not accept: no one could sign in with it, and
`ensure_email_available` raises `ValueError` for it rather than answering.

### Other ways of signing in

Any way of signing in ends in `start_session`, which password login also uses. The application
proves who the user is in its own way and asks the library to start a session:

```python
user = ...  # identity verified by the application: an OAuth callback, a magic link code...
pair = await auth.start_session(user, user_agent=request.headers.get("user-agent"))
```

Refresh, logout and revocation then work the same as after password login.

### For the application's schemas

The service checks its input itself, but a schema that checks first can point a 422 at the
field. The same rules are public, so the schema and the service cannot disagree:

| Name | What it gives the schema |
|---|---|
| `normalize_email(email)` | the form an address is stored and looked up in |
| `is_supported_email(email)` | whether that form fits what the users table stores |
| `password_length(password)` | the length the password limits apply to, after normalization |
| `MAX_PASSWORD_LENGTH` | the longest password the library accepts |
| `has_invalid_password_characters(password)` | whether a new password holds a character `PasswordInvalidCharacters` stands for |

The shortest password is the application's own `AuthConfig.min_password_length`.

## Schema

The columns the mixins add, as Postgres reports them. The application adds its own key, the
session's foreign key and any columns of its own, and generates the migrations. A change to
this schema comes only in a minor or major version.

The library sets no server defaults: `password_changed_at`, `password_version`, `id`,
`refresh_generation`, `created_at` and `last_used_at` get their defaults in Python.

| Model | Column | Type | Nullable |
|---|---|---|---|
| user | email | VARCHAR(255) | no |
| user | hashed_password | VARCHAR(255) | no |
| user | password_changed_at | TIMESTAMP WITH TIME ZONE | no |
| user | password_version | INTEGER | no |
| session | id | UUID | no |
| session | refresh_token_hash | VARCHAR(64) | no |
| session | previous_refresh_token_hash | VARCHAR(64) | yes |
| session | refresh_generation | INTEGER | no |
| session | rotated_at | TIMESTAMP WITH TIME ZONE | yes |
| session | user_agent | VARCHAR(512) | yes |
| session | created_at | TIMESTAMP WITH TIME ZONE | no |
| session | last_used_at | TIMESTAMP WITH TIME ZONE | no |
| session | expires_at | TIMESTAMP WITH TIME ZONE | no |
| session | revoked_at | TIMESTAMP WITH TIME ZONE | yes |
| session | revoked_reason | sessionrevocationreason | yes |

| Model | Constraint | Definition |
|---|---|---|
| user | unique | email |
| session | primary key | id |
| session | check_user_session_revoked_reason_matches_revoked_at | (revoked_at IS NULL) = (revoked_reason IS NULL) |

| Enum | Values |
|---|---|
| sessionrevocationreason | LOGOUT, REUSE_DETECTED, REVOKED_BY_USER, PASSWORD_CHANGED |

The unique constraint on `email` is named by Postgres or by the application's naming
convention. The check constraint has a name of its own, but a naming convention with a `ck`
template rewrites it as well: under such a convention the migration carries the rewritten
name, not the one in the table above.

## Requirements

The library works as described only where each of these holds:

- **Python 3.11 or later, the same version on every server of the application.** Which
  characters a new password may hold follows the Unicode version of the Python running, so
  servers on different versions would accept different passwords.
- **Postgres.** Refresh, logout, login and password change serialize on `SELECT ... FOR
  UPDATE`. SQLite ignores it without an error, and the protection against concurrent requests
  is gone with it.
- **`READ COMMITTED`, the Postgres default.** Under `REPEATABLE READ` or `SERIALIZABLE`, a
  `FOR UPDATE` on a row that a concurrent transaction has changed and committed raises a
  serialization error, and the client gets a 500 instead of `InvalidCredentials` or
  `InvalidToken`. The concurrency tests run under `READ COMMITTED`, in the orders they set up,
  not in every possible interleaving.
- **The service comes from `build_auth_service`.** An `AuthService` built by hand skips the model
  checks and the `expire_on_commit=False` check.
- **No joined-table inheritance** for the user or session model.
- **Synchronized clocks (NTP)** on the servers that issue and check tokens: `iat` is checked
  without leeway, so a token from a server whose clock runs ahead is rejected as not yet valid.

## Transactions

The service owns the transaction of the database session it is given: it commits it, in some
methods more than once, and rolls it back when a method fails. So when the application calls a
method, the session must hold no uncommitted changes of the application's own; anything the
application writes, such as a counter of failed logins, goes after the call or in a session of
its own.

| Method | Database work |
|---|---|
| `authenticate` | reads the user and **commits before Argon2**, so no connection waits on the hash; then locks the user row, saves a rehashed password if one is due, starts the session and commits |
| `start_session` | deletes the user's expired sessions, creates the session and commits |
| `refresh`, `logout` | read the session without a lock and lock it only while it can still be used; save the rotation or the revocation and commit. A `logout` that ignores its token commits all the same, which writes nothing and ends its transaction |
| `change_password` | reads the user and **commits before Argon2**; then locks the user row, saves the new hash, revokes every session and commits |
| `revoke_session` | reads the session without a lock and locks it only while it is active and the user's own; revokes it and commits |
| `revoke_other_sessions`, `revoke_all_sessions` | revoke with one update and commit |
| `resolve_access_token`, `get_user_sessions`, `ensure_email_available` | only read; nothing is committed |
| `hash_new_password` | no database work |

A refresh token used again outside the grace window revokes its session, and that revocation is
committed before `InvalidToken` is raised, so the request's rollback cannot undo it.

Every method that writes or locks rows rolls the session back when it fails, on any
`Exception`, `AuthError` included, and raises the same error. A rollback that fails itself is
logged as `transaction_rollback_failed` and does not replace the original error. Cancellation
(`asyncio.CancelledError`) is let through without a rollback: awaiting the database in a
cancelled task could hang it, and closing the session rolls it back anyway.

A method that only reads leaves its transaction open: after `resolve_access_token` an endpoint
still holds one. An endpoint that goes on to a slow outside call commits or rolls back its
session first, so the connection is not held idle in a transaction.

## Development

Tests of the SQLAlchemy layer run against Postgres in a container, so Docker must be running.

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```

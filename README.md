# sessionwarden

Password and session authentication shared between applications: login, refresh tokens with
rotation, sessions, logout and password change. Endpoints, rate limits and error responses stay
in the application; the library provides the logic behind them.

Status: 0.2.0; the API may still change in minor versions before 1.0. Changes are listed in the
[changelog](CHANGELOG.md).

## Installation

The library is installed from a git tag with uv:

```toml
[project]
dependencies = [
    "sessionwarden[sqlalchemy]~=0.2.0",
]

[tool.uv.sources]
sessionwarden = { git = "https://github.com/Shadozx/sessionwarden", tag = "v0.2.0" }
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
check an access token) and password login on top of them. Any other way of signing in the
application adds later ends in `start_session`.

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

The models may carry relationships of the application's own, with any loading strategy,
`lazy="joined"` and joined collections included. The library's row locks take only the rows of
its own tables, never the rows such joins bring in.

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
- a model inherits another mapped model (joined- or single-table inheritance);
- the user key is not a single column;
- the session has no foreign key to the user key, or more than one;
- a foreign key of the session table cannot be resolved;
- the owner column is nullable;
- no index on the session table starts with the owner column, or every such index is partial
  (has a `postgresql_where`);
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
    return AuthContext(
        user_id=user.id, session_id=user_session.id, user=user, user_session=user_session
    )
```

The keys are copied as plain values for a reason. A method that writes rolls the database
session back when it fails, and a rollback expires every object loaded in it, the `User` and
`UserSession` of the context included. An async session cannot load an expired field on
access, so reading `context.user.id` after, say, `CurrentPasswordIncorrect` raises
`MissingGreenlet` and turns a 400 into a 500. After a call that may fail, the endpoint and the
exception handlers read `context.user_id` and `context.session_id`; the objects serve before it.
The same plain values, not the objects, go into the log context: `User` holds the password hash
and `UserSession` the refresh token hashes.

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
range, `ensure_email_available` for an address the registration schema should have turned
down, and the methods that write for a session holding uncommitted changes (see
[Transactions](#transactions)). An exception handler for `AuthError` leaves it to the
application's handler for unexpected errors.

### Password change, sessions, registration

```python
await auth.change_password(
    context.user_id, current_password=data.current_password, new_password=data.new_password
)

# Active sessions, for a "where you are signed in" screen; the application marks the current one
page = await auth.get_user_sessions(context.user_id, limit=limit, offset=offset)
items = [to_response(s, is_current=s.id == context.session_id) for s in page.items]

await auth.revoke_session(context.user_id, session_id)
await auth.revoke_other_sessions(context.user_id, current_session_id=context.session_id)
# Every session, the current one included: "sign out everywhere", or a blocked account
await auth.revoke_all_sessions(context.user_id)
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

Any way of signing in ends in `start_session`. The application proves who the user is in its
own way and asks the library to add a session:

```python
user = ...  # identity verified by the application: an OAuth callback, a magic link code...
pair = await auth.start_session(user, user_agent=request.headers.get("user-agent"))
...  # the rest of the application's work, such as the defaults of a new account
await db_session.commit()
```

Unlike the other methods, `start_session` does not commit: the session is a step of the
application's own transaction. The application commits once all its work is done, and a failure
before that rolls back the session together with everything else, so a sign-up never leaves a
user without the rest of the account. Until the commit, the tokens name a session the database
does not hold: return them only after it. A user created in the same transaction is flushed
first (`await db_session.flush()`), so it has its key.

Refresh, logout and revocation then work the same as after password login.

### For the application's schemas

The service checks its input itself, but a schema that checks first can point a 422 at the
field. The same rules are public, so the schema and the service cannot disagree:

| Name | What it gives the schema |
|---|---|
| `normalize_email(email)` | the form an address is stored and looked up in |
| `is_supported_email(email)` | whether that form fits what the users table stores |
| `MAX_EMAIL_LENGTH` | the longest address the users table stores (255) |
| `password_length(password)` | the length the password limits apply to, after normalization |
| `MAX_PASSWORD_LENGTH` | the longest password the library accepts (128) |
| `MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION` | the longest string worth normalizing (4096): anything longer is too long a password either way |
| `has_invalid_password_characters(password)` | whether a new password holds a character `PasswordInvalidCharacters` stands for; `ValueError` past `MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION`, so a schema that checks characters before the length never scans a long string |
| `MAX_SESSION_PAGE_LIMIT` | the largest `limit` of `get_user_sessions` (500) |
| `MAX_SESSION_PAGE_OFFSET` | the largest `offset` of `get_user_sessions` (10 000), far more sessions than one user has |

The shortest password is the application's own `AuthConfig.min_password_length`, never less
than `MIN_PASSWORD_LENGTH_FLOOR` (15).

The limits of `AuthConfig` are public too, so the application's own settings can check them and
point an error at the setting: `MIN_ACCESS_TOKEN_TTL` (1 second) for `access_token_ttl`,
`MIN_SESSION_IDLE_TTL` (1 second) for `session_idle_ttl` and `MAX_REFRESH_REUSE_GRACE`
(5 minutes) for `refresh_reuse_grace`.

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
  characters a new password may hold follows the Unicode version of the Python running (see
  [Passwords](#passwords)), so servers on different versions would accept different passwords.
- **Postgres.** Refresh, logout, login and password change serialize on `SELECT ... FOR NO
  KEY UPDATE` of the user or session row. SQLite ignores it without an error, and the
  protection against concurrent requests is gone with it. The lock is the one an `UPDATE`
  that keeps the key takes, so the application's own inserts that reference a locked user or
  session do not wait for it.
- **`READ COMMITTED`, the Postgres default.** Under `REPEATABLE READ` or `SERIALIZABLE`, a
  row lock on a row that a concurrent transaction has changed and committed raises a
  serialization error, and the client gets a 500 instead of `InvalidCredentials` or
  `InvalidToken`. The concurrency tests run under `READ COMMITTED`, in the orders they set up,
  not in every possible interleaving.
- **The service comes from `build_auth_service`.** An `AuthService` built by hand skips the model
  checks and the `expire_on_commit=False` check.
- **No mapped inheritance** for the user or session model: each maps a table of its own, which
  `build_auth_service` checks. The application may still subclass them for its own needs, as
  long as it passes the base models to `build_auth_service`: a session subclass would narrow
  every query to its own rows, so "sign out everywhere" would miss the other sessions.
- **Synchronized clocks (NTP)** on the servers that issue and check tokens: `iat` is checked
  without leeway, so a token from a server whose clock runs ahead is rejected as not yet valid.

## Transactions

The service owns the transaction of the database session it is given: it commits it, in some
methods more than once, and rolls it back when a method fails. `start_session` alone is the other
way round: it adds the session to the application's transaction and leaves the commit to the
application (see "Other ways of signing in"). So when the application calls any other method,
the session must hold no uncommitted changes of the application's own; anything the application
writes, such as a counter of failed logins, goes after the call or in a session of its own.

The methods that write or lock rows check this and raise `ValueError` for a session holding an
object it has added, deleted or changed and not yet flushed. The check catches the common
mistake, not every one: it sees only what the session still has to flush. A change already
flushed (`await db_session.flush()`) and one made with a Core statement
(`db_session.execute(update(...))`) are in the transaction unseen, and the service commits them
with its own, or rolls them back when it fails.

| Method | Database work |
|---|---|
| `authenticate` | reads the user and **commits before Argon2**, so no connection waits on the hash; then locks the user row, saves a rehashed password if one is due, starts the session and commits |
| `start_session` | deletes the user's expired sessions and creates the session; **does not commit**, the application does |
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

## Passwords

**Normalization.** `Argon2Hasher` normalizes a password before hashing and verifying it, so the
application cannot forget to: non-ASCII spaces (no-break, ideographic and the other `Zs`
characters) become the ASCII space, then the string goes to NFC. This is the mapping of RFC 8265
OpaqueString. It is part of what gets hashed, so it never changes: a different mapping would
stop stored passwords from matching.

**Characters.** A new password, in `change_password` and `hash_new_password`, must pass the
OpaqueString rule, or `PasswordInvalidCharacters` is raised. The rule turns down what a user
could neither see nor type again: control characters, invisible ones (zero-width spaces, the
byte order mark, direction overrides), private use and unassigned code points, noncharacters.
Joiners pass only where a script needs them, as in Persian. Letters of every script, spaces
inside the password and emoji pass. Nothing is removed silently: apart from the space mapping
above, a new password either keeps a character as it is or is turned down.

A password being checked, at login and as the current password of a change, meets only one
character check: a lone surrogate, which has no UTF-8 form, fails at once. Everything else goes
to Argon2. The rule follows the Unicode tables of the Python running and of `precis-i18n`, and
a release of either may move a character across it; a stored password must keep working when
that happens. On Python 3.11 (Unicode 14.0), emoji added in later Unicode versions are
unassigned and so turned down in a new password.

So upgrading Python changes the rule for new passwords, just as upgrading `precis-i18n` does:
treat it as such a change, and look at what the new Unicode version adds before you upgrade. It
never touches stored passwords: NFC of a character that is already assigned does not change
between Unicode versions. Run every server of one user database on the same Python version,
and when servers on different versions come to share one database, move them all to the newer
version.

**Length.** A new password is at least `AuthConfig.min_password_length` characters (15 by
default, and never less: the library has no second factor, and NIST SP 800-63B asks 15 of a
password alone) and at most `MAX_PASSWORD_LENGTH` (128), counted after normalization. A
password being checked meets only the maximum, so raising the minimum later locks no one out.
A string longer than `MAX_PASSWORD_LENGTH_BEFORE_NORMALIZATION` (4096) is too long without
being normalized, so a huge request body never holds up the event loop.

**Argon2.** Argon2id, with the RFC 9106 "low memory" parameters by default: `time_cost=3`,
`memory_cost_kib=65536` (64 MiB), `parallelism=4`. The lowest allowed are the OWASP minimum:
2, 19456 (19 MiB) and 1.

- `Argon2Hasher(concurrency=..., max_queue=...)` runs at most `concurrency` hashes at once in
  its own worker pool, so the memory of one process peaks at about `concurrency ×
  memory_cost_kib`. Each hash runs `parallelism` threads: `concurrency × parallelism` close to
  the number of cores is a good start.
- When `concurrency + max_queue` hashes are already running or waiting, the next call raises
  `AuthServiceBusy`. Waiting hashes start oldest first. One whose request is dropped while it
  waits leaves the queue at once, with its password, and frees its slot; one dropped while
  Argon2 runs keeps its slot until the hash ends. `shutdown()` fails the waiting hashes with
  `RuntimeError` and waits for the running ones.
- A login whose stored hash was made with other parameters rehashes the password. When the
  queue is full, the upgrade is skipped and the login goes on.
- Change the parameters rarely. Until a user logs in again, their stored hash costs the old
  time, while a login for an unknown email costs the new one, so response times tell
  registered addresses from unknown ones; in accounts that never log in again, that lasts.
- A login for an unknown email runs Argon2 against a random hash all the same, so it takes as
  long as a wrong password.
- A stored hash that cannot be parsed makes the login fail as a wrong password would, with
  `InvalidCredentials`, and logs `password_hash_invalid`. That event carries no user: the
  `user_authenticate_failed` next to it does. The login still spends the time of a check
  against the random hash, which takes a slot of its own: when the queue is full by then, the
  login fails with `AuthServiceBusy`, as any other login would.

## Sessions and refresh tokens

Each login, by password or through `start_session`, creates a session row; its id is the `sid`
of both tokens.

- **Access token:** a JWT signed with `secret_key`, valid for `access_token_ttl` (15 minutes by
  default) and never past the end of its session. `resolve_access_token` checks the session on
  every request, so a revoked session stops its access tokens at once, not when they expire.
- **Refresh token:** `sid.secret.signature`, signed with `refresh_hmac_key`. Every `refresh`
  rotates it: the old token becomes the previous one and a new one is issued.
- **Lifetime:** a session expires `session_idle_ttl` (30 days) after its last refresh, and never
  later than `session_max_ttl` (90 days) after it was created; then the user logs in again.
- **Reuse:** a refresh token used again is taken for a stolen one, and the session is revoked
  with `REUSE_DETECTED`; logout with it does the same. The one exception is the previous token
  within `refresh_reuse_grace` (30 seconds by default, never longer than `access_token_ttl` or
  5 minutes): it gets the same successor the first refresh issued, so a retry after a lost
  response does not end the session. A zero `refresh_reuse_grace` turns this off: the previous
  token is a reuse even at the instant of the rotation.
- **Revocation reasons:** `LOGOUT`, `REUSE_DETECTED`, `REVOKED_BY_USER` (revoking sessions,
  "sign out everywhere") and `PASSWORD_CHANGED`.
- **Cleanup:** a user's expired sessions are deleted when that user starts a new session. There
  is no background cleanup, so the sessions of users who never log in again stay until the
  application removes them.
- **User agent:** stored once, when the session starts, and only as the client sent it:
  printable ASCII, cut to 512 characters, as RFC 9110 has it. Anything else is stored as `None`
  and logged as `user_session_user_agent_discarded`. Starlette, and so FastAPI, decodes headers
  as latin-1, so UTF-8 in a header arrives garbled and is stored as `None`; an application that
  needs non-ASCII device names decodes the header itself before passing it on.

A client keeps reuse detection working by refreshing from one place: one component holds the
refresh token, and parallel requests wait for its refresh instead of starting their own. When a
refresh gets no response, it retries at once with the same token, inside the grace window. A
longer grace forgives slower retries but also gives a thief with the previous token longer to
use it unnoticed.

A client refreshes when a request gets 401 or once the access token's `exp` has passed, not a
fixed time before it. In the last `access_token_ttl` of a session's `session_max_ttl`, refreshed
access tokens end with the session and so get shorter; a client that refreshes, say, a minute
before `exp` would refresh on every request in the session's last minute.

## Security model

What each key protects, and what follows when it leaks or is replaced. There is no key
rotation (no `kid`, no list of earlier keys): replacing a key affects everything it signed at
once.

| Key | It signs | Leaked alone | Replaced |
|---|---|---|---|
| `secret_key` | access tokens | an access token for any user with an active session, given its `sub` and `sid` | every access token stops working; clients refresh and get new ones, sessions survive |
| `refresh_hmac_key` | refresh token signatures | ends any session whose `sid` is known: a signed token with any secret is reuse | every refresh token stops working, so every user logs in again once their access token expires |
| `refresh_secret_key` | the derived refresh secrets | nothing without `refresh_hmac_key` | only retries inside the grace window fail; sessions survive, as the database holds the hash of the current secret |
| `email_fingerprint_key` | email fingerprints in the logs | addresses in the logs can be confirmed by trying candidates | new fingerprints no longer match those in older logs |

Some of what an attacker needs is not secret:

- **`sub` and `sid`** are in every access token in plain text, in the `user_authenticate_success`
  event and in the sessions table. With `secret_key`, they give access as any user with an
  active session. Protect the logs and database backups almost as the keys, and keep the keys
  apart from the backups.
- **Refresh secrets** are HMACs of `refresh-secret:{sid}:{generation}` under
  `refresh_secret_key`, and the generation is in the sessions table. Both refresh keys with the
  database give a valid refresh token for any session. Without the database, the generation is
  guessed, and a wrong guess is reuse: the session is revoked after one try. A session never
  refreshed yet is at generation 0, so there is nothing to guess.
- **The database alone** gives no tokens: it stores Argon2 hashes of passwords and SHA-256
  hashes of 256-bit refresh secrets.

Tokens themselves:

- **An access token is a bearer token:** whoever sees it, in a proxy log, a browser history or
  developer tools, uses it until it expires, with no key. The application and its proxies do
  not log the `Authorization` header or request bodies that carry tokens.
- **A stolen refresh token** used by the thief first makes the owner's next refresh reuse, and
  the session ends for both, with `refresh_token_reuse_detected` in the log. When the owner
  never refreshes, the phone switched off, the thief keeps refreshing until `session_max_ttl`
  without an alarm; the session list does not show it either, since the user agent is stored
  only at login and no IP is stored.
- **Within the grace window**, a replay of the previous token is served the current successor,
  so a thief holding the previous token in those seconds raises no alarm.
- **`secret_key` signs access tokens only.** They carry no `typ` claim, so another JWT signed
  with the same key, such as an email confirmation link, would pass as an access token if its
  claims fit.

## The application's responsibilities

The library leaves these to the application, which knows its HTTP layer, its responses and its
logs:

- **Rate limits.** Without them the Argon2 queue is a lever for denial of service, and login
  and `ensure_email_available` let anyone probe which addresses are registered. Password change
  needs a limit too: with a stolen access token it is a way to guess the current password.
  Refresh needs one per session or client address: concurrent refreshes of one session queue on
  its row lock, each holding a connection of the pool, so the database session also gets a
  `lock_timeout`.
- **Size limits** on the request body, and length limits in the schemas: an email address fits
  `MAX_EMAIL_LENGTH`, a refresh token `MAX_REFRESH_TOKEN_LENGTH`, a password `MAX_PASSWORD_LENGTH`;
  the server's limit on header size covers the access token, which the service turns down past
  `MAX_ACCESS_TOKEN_LENGTH`. The service turns longer
  input down too, but only after the request has been read and parsed.
- **Explicit response schemas.** `resolve_access_token` returns the `User` model with its
  `hashed_password`, and `get_user_sessions` returns session rows with their refresh token
  hashes; a response built from the models as they are would send them out.
- **Registration** checks the address with `is_supported_email` and hashes the password with
  `hash_new_password`. `ensure_email_available` only answers the form: two registrations can
  both pass it, and the unique constraint on `email` decides, so the application turns its
  `IntegrityError` into "email already registered".
- **The user key is no personal data.** It goes into the `sub` claim of every access token and
  into the log events, so an email address or a phone number makes a poor key.
- **The user agent is the client's text.** A screen of sessions shows it escaped, like any
  other input.
- **Nothing that records errors keeps local variables or request bodies.** The frames of the
  service hold plain passwords and live refresh tokens, and the body of a login or a password
  change holds the password. Whatever records an error with its context has to leave both out:
  - log formatters that render tracebacks: structlog's `ExceptionDictTransformer` and rich
    tracebacks get `show_locals=False`;
  - error trackers and APM agents (Sentry, Rollbar, Bugsnag, Datadog, New Relic and the like),
    many of which attach local variables or the request body by default: both turned off in
    their settings, in Sentry `include_local_variables=False` and
    `max_request_body_size="never"`;
  - anything added later that captures frames or requests, checked for the same two settings.

  A scrubber with a list of names is no substitute: the secrets sit under many names
  (`password`, `new_password`, `normalized_password`, `secret`, the arguments of a decorator),
  and a list misses whatever it does not name yet.
- **No tokens in the logs.** The application and its proxies do not log the `Authorization`
  header or request bodies with passwords and tokens. The log context carries the user and
  session keys, not the models: `User` holds the password hash, `UserSession` the refresh token
  hashes.
- **Notifications.** The library sends no mail: telling a user about a new login or a password
  change is the application's, after the call returns.
- **Sessions of users who never log in again** stay in the table until the application deletes
  them; the library deletes expired sessions only at the user's next login.

An application that validates addresses with pydantic's `EmailStr` gets one harmless alias:
`EmailStr` turns the Kelvin sign into an ASCII `K`, so `Kate@example.com` written with it signs
in to the account of `kate@example.com` and cannot register a second one.

## Log events

The library logs through `structlog.get_logger()` and never configures structlog: the
application's processors decide the format, so the events look like the application's own.
Event names, levels and fields are part of the library's interface and change only in a new
minor or major version.

What the fields hold:

- `user_id`: the user key, as the application declared it;
- `session_id`: the session id as a string;
- `email_fingerprint`: `fingerprint_email` of the address, keyed with `email_fingerprint_key`,
  for an address with no user behind it;
- `match`: how the refresh token matched, `CURRENT` or `PREVIOUS_IN_GRACE`.

No event holds an email address, a password, a token or a user agent. An access token turned
down for its signature, expiry, issuer, audience or claims logs nothing, or every expired token
would; the events below start once the token is valid.

| Event | Level | Fields | When |
|---|---|---|---|
| `user_authenticate_success` | info | `user_id`, `session_id` | a login started a session |
| `user_authenticate_failed` | warning | `user_id` or `email_fingerprint` | a wrong password, or an address with no user |
| `user_authenticate_rejected_unsupported_email` | warning | | an address the users table cannot hold, before the database |
| `user_authenticate_rejected_password_too_long` | warning | `email_fingerprint` | a password longer than any that can be set, before the database |
| `user_authenticate_rejected_password_unencodable` | warning | `email_fingerprint` | a password with a lone surrogate, before the database |
| `user_authenticate_rejected_user_deleted` | warning | `user_id` | the user was deleted while the password was checked |
| `user_authenticate_rejected_password_changed` | warning | `user_id` | the password changed while it was checked |
| `password_rehashed` | info | `user_id` | a login saved a hash with the current Argon2 parameters |
| `password_rehash_skipped_queue_full` | warning | `user_id`, `pending_count` | the hasher queue was full; the login went on with the old hash |
| `password_hash_invalid` | error | | a stored hash cannot be parsed; the login or password change fails |
| `user_session_user_agent_discarded` | warning | `user_id` | a user agent other than printable ASCII, stored as `None` |
| `user_session_refresh_success` | info | `session_id`, `match` | a refresh issued tokens |
| `user_logout_success` | info | `session_id`, `match` | a logout ended its session |
| `refresh_token_rejected_malformed` | warning | | a refresh token that is not `sid.secret.signature` |
| `refresh_token_rejected_invalid_signature` | warning | `session_id` | a refresh token with a wrong signature |
| `refresh_token_rejected_session_not_found` | warning | `session_id` | a refresh token for a session that does not exist |
| `refresh_token_used_on_revoked_session` | warning | `session_id`, `revoked_reason` | a refresh token for a revoked session |
| `refresh_token_rejected_session_expired` | info | `session_id` | a refresh token for an expired session |
| `refresh_token_reuse_detected` | warning | `session_id`, `user_id` | refresh with a reused token; the session is revoked |
| `logout_token_reuse_detected` | warning | `session_id`, `user_id` | logout with a reused token; the session is revoked |
| `refresh_replay_unavailable` | warning | `session_id` | a retry in the grace window for a session whose secret cannot be derived again |
| `token_rejected_malformed_session_id` | warning | | a valid access token whose `sid` is not a UUID: only a holder of `secret_key` could sign it |
| `token_rejected_session_inactive` | warning | `session_id` | an access token for a session that is revoked, expired or gone |
| `token_rejected_session_user_mismatch` | warning | `session_id`, `user_id`, `token_user_id` | an access token whose `sub` is not the session's user |
| `password_update_success` | info | `user_id`, `revoked_count` | a password change; every session was revoked |
| `password_update_failed` | warning | `user_id` | a password change with a wrong current password |
| `password_update_rejected_password_changed` | warning | `user_id` | the password changed while the current one was checked |
| `user_session_revoked` | info | `user_id`, `session_id` | `revoke_session` |
| `user_session_permission_denied` | warning | `user_id`, `session_id` | `revoke_session` for another user's session |
| `user_sessions_revoked` | info | `user_id`, `revoked_count` | `revoke_other_sessions` |
| `user_sessions_revoked_all` | info | `user_id`, `revoked_count` | `revoke_all_sessions` |
| `transaction_rollback_failed` | error | `error_type` | the rollback after a failed call failed too; the original error is raised |

## Development

Tests of the SQLAlchemy layer run against Postgres in a container, so Docker must be running.

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```

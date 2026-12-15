# fastapi-lowjs-auth

![FastAPI-LowJS-Auth](https://raw.githubusercontent.com/carlosplanchon/fastapi-lowjs-auth/main/assets/banner.jpg)

FastAPI LowJS auth system with backend and frontend. FastAPI + fastapi-users + fastapi-sso / HTML + TailwindCSS + AlpineJS

[![Tests](https://github.com/carlosplanchon/fastapi-lowjs-auth/actions/workflows/tests.yml/badge.svg)](https://github.com/carlosplanchon/fastapi-lowjs-auth/actions/workflows/tests.yml)
[![Version](https://img.shields.io/github/v/tag/carlosplanchon/fastapi-lowjs-auth.svg)](https://github.com/carlosplanchon/fastapi-lowjs-auth/tags)
[![Python version](https://img.shields.io/python/required-version-toml.svg?tomlFilePath=https://raw.githubusercontent.com/carlosplanchon/fastapi-lowjs-auth/main/pyproject.toml)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-0394de.svg?labelColor=1e1b1b)](https://deepwiki.com/carlosplanchon/fastapi-lowjs-auth)

## What's included

- Sign-up and sign-in with email and password, or with Google.
- Email verification, password reset, and notices when a new device signs in, the password changes or the account is deleted.
- An account page:
  - change the password;
  - change the email, approved from the current address and confirmed from the new one;
  - see the devices signed in to the account, and sign out any of them or all the others at once;
  - delete the account.
- Revocable sessions in HttpOnly cookies, plus short-lived Bearer JWTs for API clients.
- Protection against cross-site requests, rate limiting, security headers and a strict Content Security Policy.
- A frontend with no JavaScript build: Jinja templates, Alpine.js (its CSP build) and Tailwind, with no CDNs.
- Alembic migrations, a Dockerfile with a Docker Compose template, and CI with tests, lint, an image check and Dependabot.

It doesn't include two-factor authentication, passkeys or a sign-in history. It hasn't had an independent security audit either: review it before using it in production.

## Quick start

You need [uv](https://docs.astral.sh/uv/), Docker with Compose, and tmux. uv installs Python itself: the version in `.python-version` (3.14). The app runs on Python 3.11 to 3.15 (`requires-python` in `pyproject.toml`).

1. `cp src/config_template.toml src/config.toml` and fill it in.
2. `cp src/web/db/docker-compose_template.yaml src/web/db/docker-compose.yml` and set the same Postgres credentials. `DB_PORT` in `config.toml` must match the published port.
3. From the repository root: `bash tmux_start_service.sh`. It starts Postgres, runs the database migrations (`uv run alembic upgrade head`) and starts the API (`uv run src/main_api.py`).
4. Open `http://127.0.0.1:8000/login` (`http://127.0.0.1:8000/<ROOT_PATH>/login` if `ROOT_PATH` is set).

To run it all in Docker instead, see [Docker](#docker). Signing in with Google also needs an OAuth client, see [Google sign-in](#google-sign-in).

## Code layout

The app lives in `src/`:

- `auth_backend_api.py`: the app itself: middleware, static files, fastapi-users' routes and the sign-in page. `main_api.py` runs it with uvicorn.
- `users.py`: the user manager, which hooks into fastapi-users (password rules, what happens after signing up, a reset or a deletion), and the emails it sends.
- `authentication.py`: how requests sign in (the session cookie, Bearer JWTs) and the dependencies that give routes the current user, like `CurrentUser`.
- `account.py`: the account page's routes: signed-in devices, password, email and deletion.
- `google_sign_in.py`: signing in with Google.
- `sessions.py`: sessions stored as hashes, with their device and last use, the cookie that recognizes browsers, and JWTs tied to the password.
- `database.py`, `models.py` and `migrations/`: the database connection, the tables and their migrations.
- `rate_limits.py`, `origin_check.py`, `security_headers.py` and `mailer.py`: rate limiting, the cross-site check, the security headers and sending emails.
- `shared.py`: reads `config.toml`.
- `web/`: the page's template, its static files and the Tailwind source.

## Docker

The `Dockerfile` builds an image with the API. It has the locked dependencies without the dev group and runs as an unprivileged user (UID 1000). On start it brings the database up to date (`alembic upgrade head`) and then serves on port 8000. Your `config.toml` isn't in the image: it's mounted when the container starts (`CONFIG_PATH`).

To run Postgres and the API with Docker Compose:

1. `cp docker-compose_template.yaml docker-compose.yml` and fill in the Postgres credentials.
2. In `src/config.toml`, set `DB_HOST = "postgres"` (the service name), `DB_PORT = 5432` and the same credentials.
3. `docker compose -p yourproject up -d --build`.

- The API is published on `127.0.0.1:8000` only, and Postgres isn't published at all. Put a reverse proxy with HTTPS in front, and make `PUBLIC_URL` https.
- The container's user (UID 1000) must be able to read the mounted `config.toml`. On most Linux machines that's your own user (check with `id -u`); otherwise make the file readable by UID 1000.
- A reverse proxy reaches the container from a Docker network address, not from `127.0.0.1`, so the template sets `FORWARDED_ALLOW_IPS` to Docker's default ranges. Without it, every request would seem to come from the proxy and share the per-IP limits: 30 sign-in attempts per 15 minutes for the whole site, and five wrong passwords would lock an account for everyone. If you publish the port beyond `127.0.0.1`, or changed Docker's `default-address-pools`, set it to your proxy's address instead.
- Other commands run without starting the server, e.g. `docker compose -p yourproject run --rm api alembic current`.
- With several replicas, don't let each one migrate as it starts: run `alembic upgrade head` once per deploy, as its own step (like the command above), and give the replicas `uvicorn auth_backend_api:app --app-dir src` as their command.
- uvicorn takes its settings from `UVICORN_*` variables (`UVICORN_PORT`, ...). More workers (`WEB_CONCURRENCY`) or replicas need a shared store for the rate limits (`STORAGE_URI`, see [Rate limiting](#rate-limiting)).
- Passwords are hashed with Argon2 (about 0.2 s and 64 MiB each) in threads, two at a time per worker (`HASHING_SLOTS` in `src/users.py`), so sign-ins don't hold up other requests.
- The Python and uv images are pinned by digest, and Dependabot proposes their updates (see [Tests and CI](#tests-and-ci)). To update one by hand, change its tag and use the digest from `docker buildx imagetools inspect <image>:<tag>`. The image's Python can be any version the app supports (3.11 to 3.15): CI tests them all.

## Database migrations

The schema is managed with Alembic (`src/migrations/`): the app doesn't create tables on startup.

- `uv run alembic upgrade head` brings the database up to date. `tmux_start_service.sh` runs it before starting the API.
- After changing the models in `src/models.py`, run `uv run alembic revision --autogenerate -m "describe the change"`, review the file it creates in `src/migrations/versions/` and commit it. The tests, and so CI, fail if a model change has no migration. Alembic runs `ruff check --fix` on every new migration (`[post_write_hooks]` in `alembic.ini`), so it already passes the linter.
- A database created before migrations existed (the app used to create its tables itself) already has the tables: run `uv run alembic stamp head` once instead, to mark it as up to date.

## Sessions

- Browsers sign in through `/auth/cookie/login`. The session lives in an HttpOnly cookie, so JavaScript (and an XSS) can't read it. It is SameSite=Lax, Secure when `PUBLIC_URL` is https, and scoped to `ROOT_PATH`.
- The cookie is called `lowjs_session` (`SESSION_COOKIE_NAME` in `src/sessions.py`) rather than `session`, a common default. Under `ROOT_PATH` the browser also sends the cookies of an app at the domain's root, after this app's own, and only the last cookie of each name is read. Two copies of this app on one domain, one under the other's path, need different names. That goes for `lowjs_known_browser` too (`KNOWN_BROWSER_COOKIE_NAME`, see [Emails](#emails)).
- Each session is a row in the database that stores only a hash of the cookie's token.
  - Signing out ends it for real. Resetting the password, or Google taking over an unverified account, ends every session of the account.
  - Sessions last 14 days (`SESSION_LIFETIME_SECONDS` in `src/sessions.py`).
  - Expired sessions are deleted too: a user's own when they sign in again, and all of them every time the app starts.
- The account page lists the devices signed in to the account (`GET /auth/sessions`): browser and system (read from the User-Agent), IP address, when each one signed in and when it was last used. Bearer JWTs aren't stored, so they don't show up.
  - Each session keeps the User-Agent and IP address it signed in with, and they go away with it. Its last use is saved at most every 5 minutes (`LAST_USED_RESOLUTION_SECONDS` in `src/sessions.py`), so most requests don't write to the database.
  - The list names each session by a hash of its row's key: nothing in it can sign anyone in.
  - Any of them can be signed out (`DELETE /auth/sessions/{id}`). Signing out this browser's own works like signing out.
  - "Sign out of all other devices" (`POST /auth/cookie/logout-others`) doesn't change the password. It ends every session of the account, this one too, and gives this browser a new one, so a copy of its old cookie stops working as well.
  - Behind a reverse proxy, the addresses are right only if uvicorn trusts the proxy (see [Rate limiting](#rate-limiting)).
- API clients (scripts, mobile apps, Swagger's "Authorize") can use Bearer JWTs from `/auth/jwt/login`.
  - They carry a fingerprint of the password, so they stop working as soon as it changes: a change, a reset, or Google taking over an unverified account. The client then signs in again.
  - They can't be revoked any other way (signing out doesn't end them), so they last one hour.
- State-changing requests that a browser sends from another site are rejected with `403`: their `Origin` must be `PUBLIC_URL` or the host the request went to. This adds to SameSite and also covers sign-in.

## Account

- Signed-in users change their password from the account page (`POST /auth/change-password`), which asks for the current one. That ends every other session of the account and gives this browser a new one.
- They change their email from the account page (`POST /auth/request-email-change`), with their password, in two steps:
  - The current address gets a link to approve the change. This happens always, even if it isn't verified, so someone who only knows the password can't move the account.
  - Then the new address gets a link to confirm it. The account ends up verified with the new email, the old address gets a notice, and sessions stay.
  - Changing or resetting the password cancels pending changes.
  - If the current address can't approve (a typo at sign-up, a lost mailbox), delete the account and sign up again.
  - Google sign-in matches accounts by email: after a change, signing in with Google with the old address creates a new, separate account.
- They can delete their account from the account page (`POST /auth/delete-account`), which asks for their password. Accounts created with Google set one first with the reset link.
  - Deletion is immediate: the user and every session go, Bearer JWTs stop working, and verified addresses get a "Your account was deleted" email.
  - A superuser's `DELETE /users/{id}` gets the same cleanup and email.
  - Tables you add with a foreign key to `user` need `ON DELETE CASCADE`: otherwise deleting fails, and changes nothing.
  - Deletion doesn't reach emails already sent, logs (the `console` email backend logs whole emails) or database backups.
- There's no `PATCH /users/me`: fastapi-users' version changed the password without the current one, and the email without confirming it, so anyone with a session could take the account over (new email, then "forgot password").

## Google sign-in

- To set it up, create an OAuth client of type "Web application" in the Google Cloud console.
  - Its authorized redirect URIs must include `GOOGLE_REDIRECT_URI`, written exactly as in `config.toml`, including `ROOT_PATH`.
  - Its client ID and secret go in the `[google]` section.
- Google only returns verified emails, so signing in with Google marks the account as verified.
- If an unverified email/password account already uses that email, Google wins, since whoever set its password never proved they own the email: the user gets into that account, the old password stops working, and every earlier session and Bearer JWT of the account ends. Accounts that verified their email keep their password.

## Emails

- Signing up sends a verification link; users can sign in before verifying, and the account page lets them ask for a new link. Routes that need a verified email can use `fastapi_users.current_user(active=True, verified=True)`.
- "Forgot your password?" emails a reset link. Using it also verifies the account, since the link went to that address.
- Changing the email sends an approval link to the current address, then a confirmation link to the new one, and a notice to the old one once it's done (see [Account](#account)).
- Changing or resetting the password emails a "Your password was changed" notice. If it wasn't the owner, they find out and can take the account back with a reset link, which always reaches them because the email only changes with the current address's approval.
- Deleting an account emails a "Your account was deleted" notice, but only to verified addresses: anyone can sign up someone else's address, and signing up and deleting over and over would flood it.
- Signing in from a device the account hasn't been used on emails a "New sign-in to your account" notice: the device and IP address, as the list of signed-in devices shows them, and what to do if it wasn't the owner.
  - Only verified addresses get it, for the same reason as the deletion notice. Until then, signing in just marks the browser, so the one used to sign up isn't new once the address is verified.
  - Browsers are recognized by a cookie, `lowjs_known_browser` (`KNOWN_BROWSER_*` in `src/sessions.py`). It's HttpOnly, lasts a year from the last sign-in and remembers up to 10 accounts, each as a keyed hash, so nobody can make one up for an account. Signing out keeps it. Another browser, a private window or cleared cookies count as a new device.
  - Signing in with Google gets the notice too, except when it creates the account or takes over an unverified one: whoever signs in owns the address.
  - API clients that keep no cookies would look new at every sign-in, and their tokens last an hour. So sign-ins through `/auth/jwt/login` are also told apart by IP address and User-Agent: one notice each per 30 days (`API_CLIENT_NOTICES` in `src/rate_limits.py`, kept where the rate limit counters are).
- Links are built from `[app] PUBLIC_URL`, never from the request's Host header, so a forged Host can't redirect reset links. Links expire after 60 minutes.
- A link opens a page with a button, and nothing happens until the person clicks. Mail scanners open links too: a verification that ran on its own could verify an address its owner never saw.
- The emails and pages that verify an address or confirm a new one tell whoever didn't ask for them not to confirm. Anyone can type someone else's address when signing up or changing their email; if the owner confirmed it, that account would be verified with a password someone else knows, and signing in with Google would later take the owner into it.
- `[email] BACKEND = "console"` writes emails to the server log instead of sending them (development only). For real delivery set `BACKEND = "smtp"` and the `SMTP_*` settings. To try SMTP locally, a catch-all server such as [Mailpit](https://mailpit.axllent.org/) works: `SMTP_HOST = "127.0.0.1"`, `SMTP_PORT = 1025`, `SMTP_SECURITY = "none"`.
- Emails go out after the response, from the app itself. A failure that may pass (no connection, a timeout, a 4xx answer) is retried after 2 and then 10 seconds (`RETRY_DELAYS_SECONDS` in `src/mailer.py`). An email that still fails, or that the server refuses (a 5xx answer, a wrong password), is lost, and the log says so. There's no queue either: stopping the app waits for the emails still going out, but a killed or crashed process loses them. If every email must arrive, send them through a persistent queue.

## Rate limiting

Sign-in, registration, password and email changes, account deletion and the routes that send emails are rate limited. Over a limit, the API answers `429` with a `Retry-After` header.

| Limit | Default |
|---|---|
| Failed sign-ins in a row, per IP and email (a successful sign-in resets it) | 5 per 15 minutes |
| Sign-in attempts per IP | 30 per 15 minutes |
| Reset, verification and email-change emails per address, counted whether the account exists or not | 3 per hour |
| Reset, verification and email-change email requests per IP | 10 per hour |
| Registrations per IP | 10 per hour |
| Registrations per address, since each one emails a verification link | 3 per hour |
| Wrong current passwords in a row, per account, counted together for password changes, email changes and account deletion (a correct one resets it) | 5 per 15 minutes |

- Change them in the optional `[rate_limits]` section of `config.toml` (see `config_template.toml`).
- Counters live in memory, per process. With several workers or replicas, set `STORAGE_URI = "redis://..."` (and `uv add redis`) so they share them.
- Behind a reverse proxy, uvicorn must trust it to see the real client IPs. By default it trusts `127.0.0.1` and `::1`; for a proxy elsewhere, set `FORWARDED_ALLOW_IPS` to its address (the Docker Compose template already does, see [Docker](#docker)). Don't trust every address if the app can be reached directly: clients could fake their IP with `X-Forwarded-For`.

## Security headers

Every response carries:

- `X-Content-Type-Options: nosniff`: browsers use the declared content type instead of guessing one.
- `X-Frame-Options: DENY`: other sites can't show the app inside a frame (clickjacking).
- `Referrer-Policy: same-origin`: other sites don't see the app's URLs. (`no-referrer` would make browsers send `Origin: null` with the app's own form posts, which the Origin check rejects.)
- `Strict-Transport-Security: max-age=31536000`, only when `PUBLIC_URL` is https: for a year, browsers reach this host only over https. They remember it even if you go back to http, so use an https `PUBLIC_URL` only once the host is on https to stay.

HTML pages also get a strict Content Security Policy (`src/security_headers.py`): scripts, styles, images, requests and form posts only from the app itself, nothing inline, no `eval`, and no framing (`frame-ancestors 'none'`). In practice:

- No `<script>` blocks, `style="..."` attributes or `onclick="..."` handlers in the templates: put the code in `src/web/static/`. The tests check it.
- To load something from another site (fonts, analytics), add it to `CONTENT_SECURITY_POLICY`.
- FastAPI's `/docs` and `/redoc` load Swagger UI and ReDoc from a CDN with inline scripts, so they don't get the CSP.

## Frontend assets

No CDNs at runtime: the page loads its CSS, JS and images from `src/web/static/`. They're served with `Cache-Control: no-cache`, so browsers check with the server before reusing them (a `304` when nothing changed): after a deploy, the new page never runs with an old `app.js`.

- CSS: Tailwind v4, compiled from `src/web/tailwind.css`. After changing classes in the templates, run `bash build_css.sh` and commit `src/web/static/app.css`. The script downloads the Tailwind standalone CLI to `.tools/` on first use (no Node.js needed) and checks it against a pinned checksum.
- Icon: `favicon.svg`, declared in `login.html`. Otherwise browsers ask for `/favicon.ico` at the domain's root, outside `ROOT_PATH`.
- JS: the page's logic is in `app.js`, as an Alpine component (`Alpine.data("authApp", ...)`).
- The page points to its files and to the API by path (with `ROOT_PATH` in front), not by full URLs: nothing in it comes from the request's Host header.
- Alpine.js: `alpine-csp-3.17.4.min.js`, the CSP build (`dist/cdn.min.js` from the `@alpinejs/csp` npm package), so the CSP doesn't need `'unsafe-eval'`. Its expressions are simpler than the regular build's (no arrow functions, template literals or globals like `window`): keep the attributes short and the logic in `app.js`. To update it, replace the file and its reference in `login.html`.

## Tests and CI

- `uv run pytest` runs the tests (with SQLite and a simulated Google login, no Postgres needed), in parallel: one process per CPU, with pytest-xdist. Add `-n0` to run them in a single process: it's quicker for a single test, and debuggers and `-s` need it.
- They run on every Python version in `requires-python` (3.11 to 3.15) in CI. To try one locally, `uv run --isolated --python 3.11 pytest` runs them in a temporary environment with that version, leaving `.venv` alone.
- To run them on Postgres too, as CI does, give them a server where they can create databases: each test creates one of its own and drops it afterwards. For example, `docker run --rm -d -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:5433:5432 postgres:17-alpine`, a few seconds for it to start, then `TEST_DATABASE_URL=postgresql+asyncpg://postgres:postgres@127.0.0.1:5433/postgres uv run pytest`.
- `uv run ruff check` runs the linter: ruff's default rules (likely bugs, modern syntax, import order) plus a few more error rules (`pyproject.toml`). `uv run ruff check --fix` fixes most findings. Ruff's version is pinned in `uv.lock`, so its defaults only change when Dependabot updates it, and any new finding shows up in that pull request's CI.

GitHub Actions (`.github/workflows/tests.yml`) runs on every push to `main`, every pull request and every Monday:

- the linter, and a check that `src/web/static/app.css` matches the templates;
- the tests on every Python version the app supports (3.11 to 3.15): on SQLite, then again on Postgres (the compose templates' version), where transactions and migrations behave as in production;
- the Docker image, built and started from the compose template with Postgres. It checks that the API serves the sign-in page, and that no password from `config.toml` or the compose file ended up in the image.

Dependabot (`.github/dependabot.yml`) opens monthly pull requests for the actions, the Python packages and the Docker images.

- The Python packages include the ones they depend on, like Starlette under FastAPI: by default Dependabot leaves those alone, and they can get old with known vulnerabilities.
- Minor and patch updates come grouped, one pull request per kind; major ones come one by one.
- A new release waits a week before Dependabot proposes it. The uv image can't wait, because its registry gives no release dates.
- It doesn't propose a new Python version, which is a decision of its own, or a new major version of Postgres, which can't read the previous one's data.

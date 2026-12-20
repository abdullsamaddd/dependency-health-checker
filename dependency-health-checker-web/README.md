# Dependency Health Checker

A small Django web app that takes a `package.json` or `requirements.txt` and generates a **Dependency Health Report**: a 0-100 health score for every library, an overall project score, and a list of suggestions, so you can tell whether a library is abandoned *before* you adopt it.

Built as a portfolio project to demonstrate Django fundamentals: talking to third-party REST APIs, handling errors gracefully, storing results in PostgreSQL, and rendering a clean, responsive frontend with plain HTML/CSS/JS, with no frontend framework.

## Features

- **Paste or upload** a `package.json` or `requirements.txt` (the type is auto-detected) and get clear validation errors if it isn't valid.
- **Registry integration**: fetches release history from PyPI and npm, and known vulnerabilities from OSV.dev.
- **Per-dependency health score (0-100)** from a transparent, rule-based formula (see [How the score works](#how-the-score-works)).
- **Overall project score** with a score ring, stat cards, and status badges.
- **Maintenance status**: Active, Slowing, Stale, Likely abandoned, Deprecated, or Archived.
- **Suggestions** generated automatically from anything that didn't fully pass ("Replace X", "Upgrade Y").
- **Analysis history**: every analysis is saved to PostgreSQL and can be reopened later without calling any API again.
- **Filter and search** the dependency list by name or status; **export** any report as JSON.
- **Polished, responsive UI** with loading, empty and error states, and automatic dark mode.

## Technologies used

| Layer | Technology | Why |
|---|---|---|
| Backend | Python 3 + Django | Routing, forms, ORM, templates |
| Database | PostgreSQL | Stores every past analysis for the History page |
| HTTP client | `requests` | Calls PyPI, npm, OSV.dev and (optionally) GitHub |
| Config | `python-dotenv` | Loads secrets/config from a `.env` file |
| DB driver | `psycopg2-binary` | Lets Django talk to PostgreSQL |
| Frontend | Django templates, plain HTML/CSS, vanilla JS | No framework, kept simple on purpose |

One Django project, one app. No Docker, no Celery/Redis, no machine learning.

## How the external APIs are used

All HTTP calls live in `checker/registry_service.py`:

- `get_pypi_package(name)` - `GET https://pypi.org/pypi/{name}/json` (release dates, "Inactive" classifier, repo link)
- `get_npm_package(name)` - `GET https://registry.npmjs.org/{name}` (release dates, `deprecated` notice, repo link)
- `get_vulnerabilities(name, ecosystem, version)` - `POST https://api.osv.dev/v1/query` (known advisories for that version)
- `get_github_repo(url)` - `GET https://api.github.com/repos/{owner}/{repo}` *(optional, only to detect archived repos)*

No package code is ever downloaded or executed. A `GITHUB_TOKEN` is optional and only raises the GitHub rate limit.

**Error handling.** The service raises one of two exceptions, which the analyzer turns into a friendly per-package status instead of a stack trace:

- `PackageNotFoundError` - the registry returned 404 -> status **NOT FOUND**
- `RegistryError` - network problem, timeout, rate limit or bad response -> status **ERROR** (requests are retried up to 3 times)

If the vulnerability service is down, the report still works and shows a visible warning that scores ignore vulnerabilities, rather than silently calling everything healthy.

## How the score works

Each package starts at **100** and loses points:

| Signal | Penalty |
|---|---|
| Last release <= 1 year ago | 0 |
| 1-2 years / 2-3 years / 3-5 years / over 5 years | -10 / -25 / -40 / -55 |
| Deprecated on npm, or "Inactive" on PyPI | -50 |
| Archived GitHub repository (optional check) | -50 |
| Each vulnerability: critical / high / medium / low | -40 / -30 / -15 / -5 (total vulnerability penalty capped at -60) |

**Status:** `HEALTHY` (80+), `WATCH` (60-79), `AT RISK` (40-59), `UNHEALTHY` (under 40).
Anything deprecated, archived, or with no release in about 4 years is labelled **`ABANDONED`**, whatever its score.

**Project score** = average of all dependency scores, minus 5 points for each abandoned dependency (max -25).

Every rule lives in `checker/health_score.py` as small, readable functions with the numbers at the top of the file, so anyone can see exactly why a package got its score, and change the rules.

## Honest limitations

This is a simple automated indicator, not a security audit.

- **A quiet package isn't always a dead one.** Small, finished libraries can go years without a release and be perfectly fine.
- **Version checked:** exact pins (`==1.2.3`, `"1.2.3"`) are checked for that version. For ranges (`^4.0`, `>=2`) the **latest** version is assumed, because lock files aren't read yet.
- **Vulnerability data** is only as complete and as current as OSV.dev.
- Only plain registry dependencies are checked; git/URL/file/workspace dependencies are skipped. `peerDependencies` are ignored.
- The analysis runs **synchronously** during the request, so there's a cap (default 75 dependencies) and large manifests take a few seconds.
- No user accounts: history is shared by everyone using the app (fine for a portfolio/demo, not for a multi-user product).

## Project structure

```
dependency-health-checker/
├── manage.py
├── requirements.txt
├── .env.example
├── config/                      # Django project settings
│   ├── settings.py  urls.py  wsgi.py  asgi.py
├── checker/                     # The one Django app
│   ├── models.py                # Analysis + DependencyResult
│   ├── forms.py                 # Validation + parsing of the submitted manifest
│   ├── parsers.py               # package.json / requirements.txt parsing
│   ├── registry_service.py      # All HTTP calls (PyPI, npm, OSV, GitHub)
│   ├── health_score.py          # All scoring rules + suggestions (pure functions)
│   ├── analyzer.py              # Runs the lookups in parallel and saves results
│   ├── views.py  urls.py  admin.py
│   ├── tests.py                 # 20 tests, registries mocked
│   └── migrations/
├── templates/
│   ├── base.html
│   └── checker/  home.html  report.html  history.html
└── static/checker/
    ├── css/style.css
    └── js/main.js
```

## Installation

### 1. Prerequisites

- Python 3.11+
- PostgreSQL 13+ *(optional: skip it and the app uses a local SQLite file, handy for a quick look)*

### 2. Create a virtual environment and install dependencies

```bash
cd dependency-health-checker
python3 -m venv venv
source venv/bin/activate        # on Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Set up PostgreSQL

```sql
CREATE DATABASE dep_health;
CREATE USER dep_health_user WITH PASSWORD 'choose-a-password';
GRANT ALL PRIVILEGES ON DATABASE dep_health TO dep_health_user;
ALTER DATABASE dep_health OWNER TO dep_health_user;   -- needed on PostgreSQL 15+
```

### 4. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env`: set a long random `SECRET_KEY` and your `DB_*` values. **To use SQLite instead, delete the `DB_*` lines.**

### 5. Migrate and run

```bash
python manage.py migrate
python manage.py createsuperuser   # optional, for /admin/
python manage.py runserver
```

Visit <http://127.0.0.1:8000/>.

### Run the tests

```bash
python manage.py test
```

The tests mock all network calls, so they run offline and need no PostgreSQL.

## How to try the major features

1. **Validation:** submit an empty form, or paste `{broken`. You get a clear error and nothing is saved.
2. **Analyze:** click **Try an example -> package.json**, then **Analyze dependencies**. You'll see a score ring, stat cards, suggestions and a dependency list. (The example includes `request` and `left-pad`, which npm marks as deprecated.)
3. **Drill in:** click a dependency to see the reasons behind its score and any vulnerabilities. Use the filter box and status chips.
4. **Not found:** add a made-up package name to a `requirements.txt`. It's reported as **NOT FOUND** instead of crashing.
5. **History:** open `/history/`. Every past analysis loads instantly from the database.
6. **Export:** click **Export JSON** on any report.
7. **Admin (optional):** `/admin/` shows the raw stored analyses and per-dependency results.

## Architecture overview

A standard Django MVT app with exactly one app, `checker`:

- `registry_service.py` is the only file that talks to the internet. It returns plain data objects or raises one of two exceptions.
- `health_score.py` is the only file that knows how to turn that data into scores, labels and suggestions. It has no HTTP and no database.
- `analyzer.py` ties the two together (lookups run in a small thread pool) and writes an `Analysis` plus one `DependencyResult` per package.
- `views.py` follows POST -> redirect -> GET, so reloading a report never re-runs the analysis.
- Templates are plain Django templates; `main.js` only adds the button loading state, the "try an example" buttons and client-side filtering.

Each file answers one question: "what do the registries say?", "how healthy is that?", or "what does the user see?"

## Future improvements

- Read lock files (`package-lock.json`, `poetry.lock`) to check the exact installed versions.
- Support `pyproject.toml`, `Pipfile`, `Cargo.toml` and `go.mod`.
- Cache registry responses for an hour so re-analyzing the same libraries is instant.
- Move lookups to a background task (django-q or Celery) for large manifests, with a progress page.
- Add user accounts so each person only sees their own history.
- Add contributor-activity ("bus factor") signals from GitHub.

## License

MIT, see [LICENSE](LICENSE). Remember to put your own name in it.

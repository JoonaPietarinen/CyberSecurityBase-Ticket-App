# Support Ticket Web Application (OWASP Top 10 Cybersecurity Course Project)

A simple Django support ticket web application built for cybersecurity course using only **Django** and the **Python standard library**.

> **Warning:** This application intentionally contains 5 OWASP Top 10 (2021) vulnerabilities **enabled by default** for educational demonstration.

---

## Features

- User registration, login, and logout (`/register/`, `/login/`, `/logout/`)
- Create, view, search (`/tickets/?q=...`), toggle status (`open` / `closed`), and delete support tickets
- Idempotent seed command (`python manage.py seed`) creating test users and sample tickets

---

## Setup & Run Instructions

### 1. Activate the virtual environment

On Windows (PowerShell):

```powershell
.\venv\Scripts\Activate.ps1
```

On macOS / Linux:

```bash
source venv/bin/activate
```

*(If you are setting up a fresh virtual environment, create one with `python -m venv venv` and install Django with `pip install -r requirements.txt`.)*

### 2. Run database migrations

```bash
python manage.py makemigrations
python manage.py migrate
```

### 3. Seed test users and sample tickets

```bash
python manage.py seed
```

This idempotently creates two users and sample tickets for each:

| Username | Password      |
| -------- | ------------- |
| `alice`  | `password123` |
| `bob`    | `password123` |

### 4. Start the development server

```bash
python manage.py runserver
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) in your browser.

---

## Included OWASP Top 10 (2021) Vulnerabilities & Fixes

Every vulnerability is **active by default** and marked with `# FLAW N (...)`. The working fix is commented out directly beneath it with `# FIX N (...)`.

**How to toggle a fix cleanly:**
- **Disable vulnerable code:** Comment out any single-line setting ending with `# COMMENT OUT TO FIX`, and any multi-line block wrapped between `# --- FLAW N: COMMENT OUT THIS BLOCK TO FIX ---` and `# --- END FLAW N ---`. (Leave unmarked lines such as `ticket = get_object_or_404(Ticket, pk=pk)` active.)
- **Enable fix code:** Under `# FIX N`, uncomment lines where `#` is immediately followed by code (no space after `#`, e.g., `#AUTH_PASSWORD_VALIDATORS = [` or `#    return HttpResponseForbidden(...)`). Keep English explanation comments (which have a single space after `#`) commented out.

### 1. FLAW 1 — A01:2021 Broken Access Control (IDOR)

- **Location:** `tickets/views.py` (`ticket_detail`, `ticket_toggle`, `ticket_delete`)
- **Vulnerability:** Tickets are fetched solely by primary key (`get_object_or_404(Ticket, pk=pk)`) without verifying `ticket.owner == request.user`. Logged in as `alice`, you can view, toggle, or delete `bob`'s tickets directly via `/tickets/<bob_ticket_id>/`, `/tickets/<bob_ticket_id>/toggle/`, and `/tickets/<bob_ticket_id>/delete/`.
- **Fix (`# FIX 1`):** Enforce ownership and return `403 Forbidden` when `ticket.owner != request.user`.

### 2. FLAW 2 — A02:2021 Cryptographic Failures

- **Location:** `config/settings.py` (`PASSWORD_HASHERS`) and `tickets/hashers.py` (`UnsaltedMD5PasswordHasher`)
- **Vulnerability:** Passwords are stored using an unsalted MD5 hash (`unsalted_md5$$<md5_hex>`). Because there is no salt, `alice` and `bob` (who both use `password123`) have identical hashes in the database, and the hashes are trivial to crack offline.
- **Inspect stored password hashes:**

  ```bash
  python manage.py shell -c "from django.contrib.auth.models import User; [print(u.username, u.password) for u in User.objects.all()]"
  ```

- **Fix (`# FIX 2`):** Put `django.contrib.auth.hashers.PBKDF2PasswordHasher` first in `PASSWORD_HASHERS` and keep `tickets.hashers.UnsaltedMD5PasswordHasher` second as a fallback. Existing users can still log in, and Django automatically upgrades their stored hash to salted `pbkdf2_sha256` on login.

### 3. FLAW 3 — A03:2021 Injection (SQL Injection)

- **Location:** `tickets/views.py` (`ticket_list`)
- **Vulnerability:** Searching via `/tickets/?q=...` executes a raw SQL query with `connection.cursor()` and interpolates `q` directly via an f-string. Logging in as `alice` and searching for:

  ```sql
  ' OR 1=1 --
  ```

  leaks all users' tickets (including `bob`'s confidential tickets).
- **Fix (`# FIX 3`):** Replace the raw SQL query with the parameterized Django ORM query `Ticket.objects.filter(owner=request.user, title__icontains=q)`.

### 4. FLAW 4 — A07:2021 Identification and Authentication Failures

- **Location:** `config/settings.py` (`AUTH_PASSWORD_VALIDATORS`) and `tickets/views.py` (`login_view`)
- **Vulnerability:** `AUTH_PASSWORD_VALIDATORS = []` allows registering weak passwords such as `123`, and `login_view` has no brute-force protection or rate limiting.
- **Fix (`# FIX 4`):** Re-enable Django's default `AUTH_PASSWORD_VALIDATORS` in `config/settings.py` and uncomment the `django.core.cache`-based rate limiting in `tickets/views.py` (locks out a username/IP for 5 minutes after 5 failed attempts and returns HTTP `429 Too Many Requests`).

### 5. FLAW 5 — A09:2021 Security Logging and Monitoring Failures

- **Location:** `config/settings.py` (`LOGGING`) and `tickets/views.py` (`login_view`, `ticket_detail`, `ticket_toggle`, `ticket_delete`)
- **Vulnerability:** `LOGGING` is unconfigured, and security-relevant events (failed logins, unauthorized ticket access attempts, and ticket deletions) are not logged.
- **Fix (`# FIX 5`):** Uncomment `LOGGING` in `config/settings.py` and the `security_logger` calls in `tickets/views.py` to log events with timestamp, client IP, username, and target resource (never passwords) to both the console and `security.log`.

---

## Running Automated Tests

```bash
python manage.py test
```

> **Note:** The test suite verifies the application in its default vulnerable state (confirming that core features work and that each flaw is exploitable). After applying the `# FIX` blocks, the vulnerability-specific tests will intentionally fail because the exploits are now blocked, while core functionality tests continue to pass.
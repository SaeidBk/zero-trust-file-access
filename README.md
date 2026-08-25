# Zero Trust File Access Control

A Flask web application that replaces a shared Administrator login with per-employee
authentication, role-based project access, and **real Windows/NTFS permission
enforcement** — built during a summer internship at an architecture firm.

## The Problem

Every employee at the firm shared a single "Administrator" login to access project
files on the company file server. This meant:

- No accountability — no way to know who changed or deleted a file
- No least privilege — an intern had the same access as the firm owner
- No audit trail of who accessed what, or when

## The Approach

Instead of just building a login page on top of the existing shared drive, this
project makes the web app the **source of truth** for access decisions, which it
then pushes down to real Windows accounts and real NTFS folder permissions —
so access control is enforced by Windows itself, not just hidden inside a website.

```
Employee logs in  →  Website checks credentials
                            │
                            ▼
                  Session + role-based permissions
                            │
                            ▼
          Admin grants/revokes access to a project
                            │
                            ▼
     Website runs real Windows commands (net user / icacls)
                            │
                            ▼
   The employee's actual mapped network drive reflects the
        change immediately — no restart, no re-login
```

## Folder structure the app manages

```
FA-Test/
    file-access-control/     ← this app
    2025/                    ← open to every employee (traverse only)
        ProjectF/
        ProjectX/
    2026/                    ← open to every employee (traverse only)
        ProjectA/             ← gated — requires an explicit grant
        ProjectB/
```

Year folders are visible to every authenticated employee by design (so people can
navigate normally), while individual project folders inside each year require an
explicit read or write grant.

## Features

- **Authentication** — per-user login with salted/hashed passwords (`werkzeug.security`)
- **Authorization** — per-project read/write access, admin role bypasses all checks
- **Real Windows integration** — creating a user on the site creates a real local
  Windows account (`net user`); granting/revoking a project sets/removes real NTFS
  permissions (`icacls`) on the matching folder
- **Admin panel** — view all users and permissions, grant/revoke access, create/delete
  users, create new project folders — all without touching Windows directly
- **Audit logging** — every login, file access, permission change, and account action
  is timestamped and written to a log with the source IP
- **File integrity checking** — SHA-256 baseline + comparison for a project's files
- **Real-time monitoring** — a `watchdog` observer detects file creation, modification,
  and deletion the instant it happens, even outside the website (e.g. someone editing
  a file directly through the mapped drive)
- **Password policy enforcement** — new accounts are checked against both a custom
  strength rule and Windows' own complexity requirements before creation

## Setup

```bash
python -m venv venv
venv\Scripts\activate      # Windows
pip install flask watchdog werkzeug

# Copy the example and fill in real users, or use the admin panel's
# "Create User" feature once the app is running (recommended — it also
# creates the matching real Windows account automatically)
copy users.json.example users.json

python app.py
```

The app expects to sit alongside year folders as siblings, e.g. `file-access-control/`
next to `2025/` and `2026/` in the same parent directory (`PROJECTS_ROOT = ".."`).

**Note:** creating Windows accounts and setting NTFS permissions requires the app to
run with sufficient Windows privileges (Administrator).

## Known limitations

- File changes detected by the real-time monitor are logged with *what* and *when*,
  but not *who* — that requires Windows' native Security auditing (SACLs) and Event
  Log parsing, which is a natural next step beyond this project's current scope.
- The read/write distinction is tracked correctly in the app and enforced at the
  Windows permission level, but a couple of NTFS-specific edge cases (e.g. delete
  behavior depending on file ownership, not just the read/write flag) mean it doesn't
  perfectly mirror a simple two-level model — documented behavior, not a bug.
- Runs on Flask's built-in development server; swapping to a production WSGI server
  (e.g. Waitress) is the last step before permanent deployment.
- Not yet pointed at the firm's actual file server — developed and tested against a
  Windows Server 2022 VM.

## Stack

Python, Flask, Werkzeug (password hashing), `watchdog` (filesystem monitoring),
native Windows `net user` / `icacls` for real account and permission management.

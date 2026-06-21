# Secure Login System

This task-4 project is a Flask-based secure login web app with hashed passwords, validation, sessions, logout, and optional 2FA.

## Features

- User registration and login with bcrypt password hashing
- Basic username and password validation
- Parameterized SQLite queries to reduce SQL injection risk
- Session-based login state and logout
- Optional TOTP-based 2FA using an authenticator app

## Run it

From the `task-4` folder:

```bash
c:/Users/chakr/OneDrive/Desktop/thiranex/.venv/Scripts/python.exe app.py
```

Then open:

```text
http://127.0.0.1:5000
```

## Notes

- Passwords are stored as bcrypt hashes, not plain text.
- Database access uses parameterized queries.
- Session cookies are HTTP-only and use SameSite protection.
- If 2FA is enabled, log in with the 6-digit code from your authenticator app.

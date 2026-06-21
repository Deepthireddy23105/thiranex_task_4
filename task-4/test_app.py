from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import bcrypt
import pyotp

from app import create_app


class SecureLoginTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "auth.sqlite3"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret",
                "DATABASE": str(self.db_path),
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.client = None

    def test_registration_stores_hashed_password(self) -> None:
        response = self.client.post(
            "/register",
            data={"username": "alice", "password": "StrongPass!123", "enable_2fa": "on"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

        import sqlite3

        with sqlite3.connect(self.db_path) as connection:
            row = connection.execute("SELECT password_hash, two_factor_enabled FROM users WHERE username = ?", ("alice",)).fetchone()

        self.assertIsNotNone(row)
        self.assertEqual(row[1], 1)
        self.assertNotEqual(row[0], b"StrongPass!123")
        self.assertTrue(bcrypt.checkpw(b"StrongPass!123", row[0]))

    def test_login_and_logout_flow(self) -> None:
        self.client.post(
            "/register",
            data={"username": "bob", "password": "StrongPass!123"},
            follow_redirects=True,
        )

        response = self.client.post(
            "/login",
            data={"username": "bob", "password": "StrongPass!123"},
            follow_redirects=True,
        )
        self.assertIn(b"Dashboard", response.data)

        logout = self.client.get("/logout", follow_redirects=True)
        self.assertIn(b"Login", logout.data)

    def test_two_factor_login_flow(self) -> None:
        self.client.get("/login")

        secret = pyotp.random_base32()
        import sqlite3

        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                "INSERT INTO users (username, password_hash, two_factor_enabled, two_factor_secret) VALUES (?, ?, ?, ?)",
                ("carol", bcrypt.hashpw(b"StrongPass!123", bcrypt.gensalt()), 1, secret),
            )
            connection.commit()

        response = self.client.post(
            "/login",
            data={"username": "carol", "password": "StrongPass!123"},
            follow_redirects=True,
        )
        self.assertIn(b"Verify 2FA", response.data)

        token = pyotp.TOTP(secret).now()
        verified = self.client.post("/two-factor/verify", data={"token": token}, follow_redirects=True)
        self.assertIn(b"Dashboard", verified.data)


if __name__ == "__main__":
    unittest.main()

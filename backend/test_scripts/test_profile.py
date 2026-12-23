import unittest
from http.cookies import SimpleCookie

from sqlalchemy import inspect, text
from werkzeug.security import check_password_hash

from app import AccountActivity, User, _login_attempts, create_app, create_user, db, initialize_database


class ProfileApiTestCase(unittest.TestCase):
    def setUp(self):
        _login_attempts.clear()
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "SECRET_KEY": "profile-test-secret-key-at-least-32-bytes",
                "JWT_SECRET_KEY": "profile-test-jwt-secret-at-least-32-bytes",
                "JWT_TOKEN_LOCATION": ["cookies", "headers"],
            }
        )
        self.client = self.app.test_client()
        initialize_database(self.app)
        with self.app.app_context():
            create_user("alice", "AlicePassword@123", role="analyst")
            bob = create_user("bob", "BobPassword@123", role="viewer")
            bob.email = "bob@example.com"
            db.session.commit()

    def _login(self, client=None, username="alice", password="AlicePassword@123"):
        client = client or self.client
        response = client.post(
            "/api/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertNotIn("access_token", response.get_json())
        cookies = SimpleCookie()
        for header in response.headers.getlist("Set-Cookie"):
            cookies.load(header)
        self.assertIn("access_token_cookie", cookies)
        self.assertTrue(cookies["access_token_cookie"]["httponly"])
        self.assertIn("csrf_access_token", cookies)
        return client

    def _csrf(self, client=None):
        csrf_cookie = (client or self.client).get_cookie("csrf_access_token")
        self.assertIsNotNone(csrf_cookie)
        return {"X-CSRF-TOKEN": csrf_cookie.value}

    def test_profile_has_authenticated_users_real_data_and_no_hash(self):
        self._login()
        response = self.client.get("/api/profile")
        self.assertEqual(response.status_code, 200, response.get_json())
        profile = response.get_json()["profile"]
        self.assertEqual(profile["username"], "alice")
        self.assertEqual(profile["role"], "analyst")
        self.assertEqual(profile["account_status"], "Active")
        self.assertIsNotNone(profile["created_at"])
        self.assertIsNotNone(profile["last_login_at"])
        self.assertNotIn("password_hash", profile)
        self.assertNotIn("auth_version", profile)

    def test_profile_requires_authentication_and_does_not_allow_inactive_login(self):
        self.assertEqual(self.client.get("/api/profile").status_code, 401)
        with self.app.app_context():
            alice = User.query.filter_by(username="alice").one()
            alice.is_active = False
            db.session.commit()
        response = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "AlicePassword@123"},
        )
        self.assertEqual(response.status_code, 401)

    def test_profile_update_validates_and_rejects_role_or_status_changes(self):
        self._login()
        bad_email = self.client.put(
            "/api/profile",
            json={"email": "not-an-email"},
            headers=self._csrf(),
        )
        self.assertEqual(bad_email.status_code, 400)

        duplicate_email = self.client.put(
            "/api/profile",
            json={"email": "BOB@example.com"},
            headers=self._csrf(),
        )
        self.assertEqual(duplicate_email.status_code, 409)

        forbidden = self.client.put(
            "/api/profile",
            json={"role": "admin", "is_active": False},
            headers=self._csrf(),
        )
        self.assertEqual(forbidden.status_code, 400)
        self.assertEqual(self.client.get("/api/profile").get_json()["profile"]["role"], "analyst")

        saved = self.client.put(
            "/api/profile",
            json={
                "full_name": "Alice Example",
                "email": "Alice@example.com",
                "phone": "+1 (555) 123-4567",
            },
            headers=self._csrf(),
        )
        self.assertEqual(saved.status_code, 200, saved.get_json())
        profile = saved.get_json()["profile"]
        self.assertEqual(profile["full_name"], "Alice Example")
        self.assertEqual(profile["email"], "alice@example.com")
        self.assertEqual(profile["phone"], "+1 (555) 123-4567")

    def test_profile_activity_is_private_and_records_only_account_events(self):
        self._login()
        self.client.put(
            "/api/profile",
            json={"full_name": "Alice Example"},
            headers=self._csrf(),
        )
        alice_activity = self.client.get(
            "/api/profile/activity?user_id=2"
        ).get_json()["activities"]
        self.assertEqual(
            {activity["action_type"] for activity in alice_activity},
            {"Successful login", "Profile updated"},
        )

        bob_client = self.app.test_client()
        self._login(bob_client, "bob", "BobPassword@123")
        bob_activity = bob_client.get("/api/profile/activity").get_json()["activities"]
        self.assertEqual(
            {activity["action_type"] for activity in bob_activity},
            {"Successful login"},
        )
        self.assertNotEqual(
            {activity["id"] for activity in alice_activity},
            {activity["id"] for activity in bob_activity},
        )

    def test_existing_user_table_is_migrated_without_losing_accounts(self):
        legacy_app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "SECRET_KEY": "legacy-test-secret-key-at-least-32-bytes",
                "JWT_SECRET_KEY": "legacy-test-jwt-secret-at-least-32-bytes",
            }
        )
        with legacy_app.app_context():
            db.session.execute(
                text(
                    'CREATE TABLE "user" ('
                    "id INTEGER PRIMARY KEY, "
                    "username VARCHAR(80) NOT NULL UNIQUE, "
                    "password_hash VARCHAR(255) NOT NULL, "
                    "role VARCHAR(50) NOT NULL, "
                    "created_at DATETIME)"
                )
            )
            db.session.execute(
                text(
                    'INSERT INTO "user" '
                    "(id, username, password_hash, role) "
                    "VALUES (7, 'legacy-user', 'existing-hash', 'viewer')"
                )
            )
            db.session.commit()

        initialize_database(legacy_app)

        with legacy_app.app_context():
            legacy_user = db.session.get(User, 7)
            self.assertEqual(legacy_user.username, "legacy-user")
            self.assertTrue(legacy_user.is_active)
            self.assertEqual(legacy_user.auth_version, 0)
            column_names = {
                column["name"]
                for column in inspect(db.engine).get_columns("user")
            }
            self.assertTrue(
                {"full_name", "email", "phone", "is_active", "auth_version"}
                .issubset(column_names)
            )

    def test_cookie_authenticated_mutations_require_csrf(self):
        self._login()
        missing_csrf = self.client.put(
            "/api/profile",
            json={"full_name": "Blocked Update"},
        )
        self.assertNotEqual(missing_csrf.status_code, 200)

        accepted = self.client.put(
            "/api/profile",
            json={"full_name": "Alice Example"},
            headers=self._csrf(),
        )
        self.assertEqual(accepted.status_code, 200, accepted.get_json())

    def test_password_change_checks_credentials_strength_and_confirmation(self):
        self._login()
        mismatch = self.client.post(
            "/api/profile/change-password",
            json={
                "current_password": "AlicePassword@123",
                "new_password": "NewStrongPassword@456",
                "confirm_password": "DifferentPassword@456",
            },
            headers=self._csrf(),
        )
        self.assertEqual(mismatch.status_code, 400)

        wrong_current = self.client.post(
            "/api/profile/change-password",
            json={
                "current_password": "wrong",
                "new_password": "NewStrongPassword@456",
                "confirm_password": "NewStrongPassword@456",
            },
            headers=self._csrf(),
        )
        self.assertEqual(wrong_current.status_code, 400)

        weak_password = self.client.post(
            "/api/profile/change-password",
            json={
                "current_password": "AlicePassword@123",
                "new_password": "short",
                "confirm_password": "short",
            },
            headers=self._csrf(),
        )
        self.assertEqual(weak_password.status_code, 400)

        reused_password = self.client.post(
            "/api/profile/change-password",
            json={
                "current_password": "AlicePassword@123",
                "new_password": "AlicePassword@123",
                "confirm_password": "AlicePassword@123",
            },
            headers=self._csrf(),
        )
        self.assertEqual(reused_password.status_code, 400)

    def test_password_change_hashes_new_password_and_revokes_all_sessions(self):
        self._login()
        another_session = self.app.test_client()
        self._login(another_session)

        changed = self.client.post(
            "/api/profile/change-password",
            json={
                "current_password": "AlicePassword@123",
                "new_password": "NewStrongPassword@456",
                "confirm_password": "NewStrongPassword@456",
            },
            headers=self._csrf(),
        )
        self.assertEqual(changed.status_code, 200, changed.get_json())

        with self.app.app_context():
            alice = User.query.filter_by(username="alice").one()
            self.assertTrue(
                check_password_hash(alice.password_hash, "NewStrongPassword@456")
            )
            self.assertNotEqual(alice.password_hash, "NewStrongPassword@456")
            self.assertTrue(
                AccountActivity.query.filter_by(
                    user_id=alice.id,
                    action_type="Password changed",
                ).first()
            )

        self.assertEqual(self.client.get("/api/profile").status_code, 401)
        self.assertEqual(another_session.get("/api/profile").status_code, 401)

        self._login(password="NewStrongPassword@456")
        self.assertEqual(self.client.get("/api/profile").status_code, 200)

    def test_logout_revokes_cookie_session_and_clears_cookies(self):
        self._login()
        response = self.client.post("/api/logout", headers=self._csrf())
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(self.client.get("/api/profile").status_code, 401)


if __name__ == "__main__":
    unittest.main()

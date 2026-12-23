import unittest
from datetime import timedelta
from http.cookies import SimpleCookie

from sqlalchemy import text

from app import (
    Asset,
    Finding,
    RemediationStatus,
    Vulnerability,
    _login_attempts,
    create_app,
    create_user,
    db,
    initialize_database,
    utc_now,
)


class VMRAPApiTestCase(unittest.TestCase):
    def setUp(self):
        _login_attempts.clear()
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "SECRET_KEY": "test-secret",
                "JWT_SECRET_KEY": "test-jwt-secret",
                "JWT_TOKEN_LOCATION": ["headers"],
            }
        )
        self.client = self.app.test_client()
        initialize_database(self.app)

        with self.app.app_context():
            create_user("admin", "AdminPass@123", role="admin")
            create_user("analyst", "AnalystPass@123", role="analyst")
            create_user("remediator", "Remediate@123", role="remediator")
            create_user("viewer", "ViewerPass@123", role="viewer")

        self.admin_hdr = self._auth_header("admin", "AdminPass@123")
        self.analyst_hdr = self._auth_header("analyst", "AnalystPass@123")
        self.remediator_hdr = self._auth_header("remediator", "Remediate@123")
        self.viewer_hdr = self._auth_header("viewer", "ViewerPass@123")

    def _auth_header(self, username, password):
        resp = self.client.post(
            "/api/login", json={"username": username, "password": password}
        )
        self.assertEqual(resp.status_code, 200, resp.get_json())
        cookie = SimpleCookie()
        for header in resp.headers.getlist("Set-Cookie"):
            cookie.load(header)
        token = cookie["access_token_cookie"].value
        return {"Authorization": f"Bearer {token}"}

    def _seed_sample_data(self):
        a1 = self.client.post(
            "/api/assets",
            json={
                "name": "Web Server 1",
                "asset_type": "Server",
                "ip_address": "192.168.1.10",
                "environment": "Production",
                "criticality": "Critical",
                "owner": "Platform Team",
            },
            headers=self.admin_hdr,
        ).get_json()["asset"]
        a2 = self.client.post(
            "/api/assets",
            json={
                "name": "Staging App",
                "asset_type": "Web Application",
                "ip_address": "staging.internal",
                "environment": "Staging",
                "criticality": "Low",
                "owner": "Dev Team",
            },
            headers=self.admin_hdr,
        ).get_json()["asset"]
        v1 = self.client.post(
            "/api/vulnerabilities",
            json={
                "cve_id": "cve-2021-44228",
                "cwe_id": "cwe-502",
                "title": "Log4Shell RCE",
                "cvss_score": 10.0,
                "published_date": "2021-12-10",
            },
            headers=self.admin_hdr,
        ).get_json()["vulnerability"]
        return a1, a2, v1

    def test_sqlite_foreign_keys_enabled(self):
        with self.app.app_context():
            result = db.session.execute(text("PRAGMA foreign_keys")).scalar()
            self.assertEqual(result, 1)

    def test_null_json_returns_400_not_500(self):
        r_login = self.client.post(
            "/api/login", data="null", content_type="application/json"
        )
        self.assertEqual(r_login.status_code, 400)
        self.assertIn("error", r_login.get_json())

        a1, _, v1 = self._seed_sample_data()
        f1 = self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.admin_hdr,
        ).get_json()["finding"]
        r_act = self.client.post(
            f"/api/findings/{f1['id']}/actions",
            data="null",
            content_type="application/json",
            headers=self.admin_hdr,
        )
        self.assertEqual(r_act.status_code, 400)

    def test_validation_rejects_bad_inputs(self):
        # Whitespace asset
        r_ws = self.client.post(
            "/api/assets",
            json={"name": "   ", "asset_type": "   "},
            headers=self.admin_hdr,
        )
        self.assertEqual(r_ws.status_code, 400)

        # Invalid IP
        r_ip = self.client.post(
            "/api/assets",
            json={"name": "Bad IP", "asset_type": "Server", "ip_address": "999.999.999.999"},
            headers=self.admin_hdr,
        )
        self.assertEqual(r_ip.status_code, 400)

        # Lowercase criticality rejected or normalized consistently
        a_ok = self.client.post(
            "/api/assets",
            json={"name": "Norm", "asset_type": "Server", "criticality": "critical"},
            headers=self.admin_hdr,
        )
        self.assertEqual(a_ok.status_code, 201)
        self.assertEqual(a_ok.get_json()["asset"]["criticality"], "Critical")

        # Duplicate asset blocked
        a_dup = self.client.post(
            "/api/assets",
            json={"name": "norm", "asset_type": "server"},
            headers=self.admin_hdr,
        )
        self.assertEqual(a_dup.status_code, 409)

        # Bad CVE, boolean CVSS, mismatched severity
        self.assertEqual(
            self.client.post(
                "/api/vulnerabilities",
                json={"cve_id": "not-a-cve", "title": "Bad", "cvss_score": 5.0},
                headers=self.admin_hdr,
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/api/vulnerabilities",
                json={"cve_id": "CVE-2024-0002", "title": "Bool", "cvss_score": True},
                headers=self.admin_hdr,
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/api/vulnerabilities",
                json={
                    "cve_id": "CVE-2024-0003",
                    "title": "Mismatch",
                    "cvss_score": 6.5,
                    "severity": "High",
                },
                headers=self.admin_hdr,
            ).status_code,
            400,
        )

    def test_case_insensitive_cve_and_auto_severity(self):
        _, _, v1 = self._seed_sample_data()
        self.assertEqual(v1["cve_id"], "CVE-2021-44228")
        self.assertEqual(v1["cwe_id"], "CWE-502")
        self.assertEqual(v1["severity"], "Critical")

        dup = self.client.post(
            "/api/vulnerabilities",
            json={"cve_id": "CVE-2021-44228", "title": "Dup", "cvss_score": 9.8},
            headers=self.admin_hdr,
        )
        self.assertEqual(dup.status_code, 409)

    def test_risk_score_bounded_and_auto_recalculated(self):
        a1, _, v1 = self._seed_sample_data()
        f1 = self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.admin_hdr,
        ).get_json()["finding"]

        # Bounded at 10.0 (not 15.0) and SLA due date auto-assigned (7 days)
        self.assertEqual(f1["risk_score"], 10.0)
        expected_due = (utc_now().date() + timedelta(days=7)).isoformat()
        self.assertEqual(f1["due_date"], expected_due)

        # Updating asset criticality recalculates linked finding risk score
        r_asset = self.client.put(
            f"/api/assets/{a1['id']}",
            json={"criticality": "Low"},
            headers=self.analyst_hdr,
        )
        self.assertEqual(r_asset.status_code, 200)
        self.assertEqual(r_asset.get_json()["recalculated_findings"], 1)
        f1_after_asset = self.client.get(
            f"/api/findings/{f1['id']}", headers=self.admin_hdr
        ).get_json()["finding"]
        self.assertEqual(f1_after_asset["risk_score"], 7.38)

        # Updating vulnerability CVSS recalculates linked finding risk score
        r_vuln = self.client.put(
            f"/api/vulnerabilities/{v1['id']}",
            json={"cvss_score": 2.0},
            headers=self.analyst_hdr,
        )
        self.assertEqual(r_vuln.status_code, 200)
        self.assertEqual(r_vuln.get_json()["recalculated_findings"], 1)
        self.assertEqual(r_vuln.get_json()["vulnerability"]["severity"], "Low")
        f1_after_vuln = self.client.get(
            f"/api/findings/{f1['id']}", headers=self.admin_hdr
        ).get_json()["finding"]
        self.assertEqual(f1_after_vuln["risk_score"], 2.17)

    def test_update_finding_to_duplicate_returns_409_not_500(self):
        a1, a2, v1 = self._seed_sample_data()
        self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.admin_hdr,
        )
        f2 = self.client.post(
            "/api/findings",
            json={"asset_id": a2["id"], "vulnerability_id": v1["id"]},
            headers=self.admin_hdr,
        ).get_json()["finding"]

        r_dup = self.client.put(
            f"/api/findings/{f2['id']}",
            json={"asset_id": a1["id"]},
            headers=self.admin_hdr,
        )
        self.assertEqual(r_dup.status_code, 409)

    def test_audit_trail_not_spoofable_and_records_real_user(self):
        a1, _, v1 = self._seed_sample_data()
        f1 = self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.analyst_hdr,
        ).get_json()["finding"]

        # Spoofed performed_by ignored
        r_act = self.client.post(
            f"/api/findings/{f1['id']}/actions",
            json={"action_type": "Patch Applied", "performed_by": "fake-ceo"},
            headers=self.remediator_hdr,
        )
        self.assertEqual(r_act.status_code, 201)
        self.assertEqual(r_act.get_json()["action"]["performed_by"], "remediator")

        # Status change records actual user (not "System")
        r_upd = self.client.put(
            f"/api/findings/{f1['id']}",
            json={"status": "Resolved"},
            headers=self.remediator_hdr,
        )
        self.assertEqual(r_upd.status_code, 200)

        acts = self.client.get(
            f"/api/findings/{f1['id']}/actions", headers=self.viewer_hdr
        ).get_json()["remediation_actions"]
        self.assertTrue(acts[0]["created_at"].endswith("Z"))
        status_act = next(a for a in acts if a["action_type"] == "Status Changed")
        self.assertEqual(status_act["performed_by"], "remediator")
        created_act = next(a for a in acts if a["action_type"] == "Finding Created")
        self.assertEqual(created_act["performed_by"], "analyst")

    def test_remediation_state_machine_and_db_status_source_of_truth(self):
        a1, _, v1 = self._seed_sample_data()
        f1 = self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.admin_hdr,
        ).get_json()["finding"]

        # Accepted requires justification
        self.assertEqual(
            self.client.put(
                f"/api/findings/{f1['id']}",
                json={"status": "Accepted"},
                headers=self.admin_hdr,
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.put(
                f"/api/findings/{f1['id']}",
                json={"status": "Resolved"},
                headers=self.admin_hdr,
            ).status_code,
            200,
        )
        # Reopening Resolved without reason is blocked
        self.assertEqual(
            self.client.put(
                f"/api/findings/{f1['id']}",
                json={"status": "Open"},
                headers=self.admin_hdr,
            ).status_code,
            400,
        )
        # Reopening with reason succeeds
        self.assertEqual(
            self.client.put(
                f"/api/findings/{f1['id']}",
                json={"status": "Open", "reason": "Regression detected in rescan"},
                headers=self.admin_hdr,
            ).status_code,
            200,
        )

        # Custom DB status is immediately accepted (single source of truth)
        with self.app.app_context():
            db.session.add(RemediationStatus(name="False Positive", description="FP"))
            db.session.commit()
        self.assertEqual(
            self.client.put(
                f"/api/findings/{f1['id']}",
                json={"status": "False Positive"},
                headers=self.admin_hdr,
            ).status_code,
            200,
        )

    def test_dashboard_excludes_resolved_and_includes_all_environments(self):
        a1, a2, v1 = self._seed_sample_data()
        f1 = self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.admin_hdr,
        ).get_json()["finding"]
        self.client.put(
            f"/api/findings/{f1['id']}",
            json={"status": "Resolved"},
            headers=self.admin_hdr,
        )

        summary = self.client.get(
            "/api/dashboard/summary", headers=self.viewer_hdr
        ).get_json()["summary"]
        self.assertEqual(summary["active_findings"], 0)
        self.assertEqual(summary["average_risk_score"], 0.0)
        self.assertEqual(summary["severity_counts"]["Critical"], 0)
        self.assertEqual(summary["top_risk_findings"], [])
        self.assertEqual(summary["asset_overview"]["production"], 1)
        self.assertEqual(summary["asset_overview"]["staging"], 1)
        self.assertEqual(summary["completion_rate"], 100)
        self.assertEqual(summary["resolved_rate"], 100)

    def test_rbac_enforcement(self):
        a1, _, v1 = self._seed_sample_data()
        f1 = self.client.post(
            "/api/findings",
            json={"asset_id": a1["id"], "vulnerability_id": v1["id"]},
            headers=self.analyst_hdr,
        ).get_json()["finding"]

        # Viewer cannot create or delete
        self.assertEqual(
            self.client.post(
                "/api/assets",
                json={"name": "Nope", "asset_type": "Server"},
                headers=self.viewer_hdr,
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/findings/{f1['id']}", headers=self.viewer_hdr
            ).status_code,
            403,
        )
        # Remediator cannot relink asset_id or delete
        self.assertEqual(
            self.client.put(
                f"/api/findings/{f1['id']}",
                json={"asset_id": a1["id"]},
                headers=self.remediator_hdr,
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/findings/{f1['id']}", headers=self.analyst_hdr
            ).status_code,
            403,
        )
        # Admin can delete
        self.assertEqual(
            self.client.delete(
                f"/api/findings/{f1['id']}", headers=self.admin_hdr
            ).status_code,
            200,
        )

    def test_logout_revokes_token(self):
        hdr = self._auth_header("viewer", "ViewerPass@123")
        self.assertEqual(
            self.client.get("/api/auth/me", headers=hdr).status_code, 200
        )
        self.assertEqual(
            self.client.post("/api/logout", headers=hdr).status_code, 200
        )
        self.assertEqual(
            self.client.get("/api/auth/me", headers=hdr).status_code, 401
        )

    def test_pagination_and_filtering(self):
        self._seed_sample_data()
        res = self.client.get(
            "/api/assets?page=1&per_page=1&environment=Production",
            headers=self.viewer_hdr,
        )
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertEqual(len(body["assets"]), 1)
        self.assertEqual(body["pagination"]["total"], 1)
        self.assertEqual(body["assets"][0]["name"], "Web Server 1")

    def test_login_rate_limiting(self):
        for _ in range(10):
            resp = self.client.post(
                "/api/login", json={"username": "admin", "password": "wrong"}
            )
            self.assertEqual(resp.status_code, 401)
        blocked = self.client.post(
            "/api/login", json={"username": "admin", "password": "wrong"}
        )
        self.assertEqual(blocked.status_code, 429)


if __name__ == "__main__":
    unittest.main(verbosity=2)

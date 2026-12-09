from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import ssl
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from ogk_shared.activity_events import (
    ALLOWED_ACTIVITY_EVENT_TYPES,
    STRICT_ACTIVITY_FIELDS,
    StrictActivityEventRecord,
    build_strict_activity_event,
    extract_second_level_domain,
    normalize_activity_subject,
)
from ogk_shared.crypto_utils import (
    build_tls12_ssl_context,
    decrypt_sensitive_field,
    encrypt_sensitive_field,
    has_cryptography,
    hash_device_secret,
    normalize_cert_pin,
    parse_cert_pins,
    resolve_runtime_key,
    sign_policy_payload,
    verify_cert_pin,
    verify_policy_payload,
)

_HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
_HAS_SQLALCHEMY = importlib.util.find_spec("sqlalchemy") is not None
_HAS_PYDANTIC = importlib.util.find_spec("pydantic") is not None
_HAS_PYJWT = importlib.util.find_spec("jwt") is not None
_HAS_UVICORN = importlib.util.find_spec("uvicorn") is not None
_HAS_FULL_SERVER_STACK = (
    _HAS_FASTAPI and _HAS_SQLALCHEMY and _HAS_PYDANTIC and _HAS_PYJWT
)


class SecurityPrivacyOfflineUnitTests(unittest.TestCase):
    def test_strict_7_field_event_and_sld_stripping(self) -> None:
        self.assertEqual(
            STRICT_ACTIVITY_FIELDS,
            (
                "ts",
                "device_id",
                "child_id",
                "type",
                "subject",
                "duration_sec",
                "policy_id",
            ),
        )
        self.assertEqual(
            ALLOWED_ACTIVITY_EVENT_TYPES,
            frozenset(
                {
                    "app_start",
                    "app_stop",
                    "domain_query",
                    "blocked_app",
                    "blocked_domain",
                    "quota_warning",
                    "locked",
                    "unlock_request",
                    "override_granted",
                }
            ),
        )

        # Full URL + query + fragment must be stripped strictly down to second-level domain
        self.assertEqual(
            extract_second_level_domain(
                "https://sub.olm.vn/toan/bai-1?token=secret#section"
            ),
            "olm.vn",
        )
        self.assertEqual(
            extract_second_level_domain("https://www.math.edu.vn/lop-5/de-thi"),
            "math.edu.vn",
        )

        dom_event = build_strict_activity_event(
            ts="2026-12-04T10:00:00Z",
            device_id="dev-01",
            child_id="child-an",
            event_type="domain_query",
            subject="https://sub.olm.vn/toan/bai-1?token=secret#top",
            duration_sec=0,
            policy_id="pol-dev-01-v3",
        )
        self.assertEqual(dom_event.subject, "olm.vn")
        self.assertEqual(
            tuple(dom_event.to_dict().keys()), STRICT_ACTIVITY_FIELDS
        )

        # App path must be stripped strictly down to executable basename
        app_event = build_strict_activity_event(
            ts="2026-12-04T10:05:00Z",
            device_id="dev-01",
            child_id="child-an",
            event_type="blocked_app",
            subject=r"C:\Users\An\Downloads\game.exe",
            duration_sec=120,
            policy_id="pol-dev-01-v3",
        )
        self.assertEqual(app_event.subject, "game.exe")
        self.assertEqual(
            normalize_activity_subject("System Quota Lock", "locked"),
            "System Quota Lock",
        )

        with self.assertRaises(ValueError):
            build_strict_activity_event(
                ts="2026-12-04T10:05:00Z",
                device_id="dev-01",
                child_id="child-an",
                event_type="window_title_capture",
                subject="secret",
                duration_sec=0,
                policy_id="pol-1",
            )

        with self.assertRaises(ValueError):
            StrictActivityEventRecord(
                ts="2026-12-04T10:05:00Z",
                device_id="dev-01",
                child_id="child-an",
                type="app_start",
                subject="notepad.exe",
                duration_sec=-5,
                policy_id="pol-1",
            )

    def test_hmac_policy_signing_and_tamper_rejection(self) -> None:
        secret = "unit-test-hmac-secret-key-0123456789"
        policy_payload = {
            "deviceId": "dev-01",
            "childId": "child-an",
            "policyVersion": 4,
            "dailyLimitMinutes": 90,
            "weekdayLimitMinutes": 90,
            "weekendLimitMinutes": 120,
            "lockedByParent": False,
            "safeSearchEnabled": True,
        }
        signature = sign_policy_payload(policy_payload, secret)
        self.assertEqual(len(signature), 64)

        signed_copy = {
            **policy_payload,
            "policySignature": signature,
            "signatureAlg": "HMAC-SHA256",
            "signedAt": "2026-12-04T10:00:00Z",
        }
        self.assertTrue(verify_policy_payload(signed_copy, signature, secret))

        # Any modification of enforced policy fields invalidates the HMAC
        tampered = {**signed_copy, "dailyLimitMinutes": 999}
        self.assertFalse(verify_policy_payload(tampered, signature, secret))
        self.assertFalse(
            verify_policy_payload(signed_copy, signature, "wrong-secret-key")
        )
        self.assertFalse(verify_policy_payload(signed_copy, "", secret))

    def test_runtime_key_device_hash_and_tls12_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            key_file = Path(tmpdir) / ".ogk_test_key"
            k1 = resolve_runtime_key(
                env_var_name="OGK_TEST_MISSING_ENV_KEY_XYZ",
                key_file=key_file,
                use_dpapi_for_keyfile=False,
            )
            self.assertEqual(len(k1), 32)
            self.assertTrue(key_file.exists())
            if os.name != "nt":
                self.assertEqual(key_file.stat().st_mode & 0o077, 0)

            # Reloading returns the exact persisted runtime key
            k2 = resolve_runtime_key(
                env_var_name="OGK_TEST_MISSING_ENV_KEY_XYZ",
                key_file=key_file,
                use_dpapi_for_keyfile=False,
            )
            self.assertEqual(k1, k2)

        fp_hash = hash_device_secret("machine-secret-fingerprint-001")
        self.assertEqual(len(fp_hash), 64)
        self.assertEqual(fp_hash, hash_device_secret("machine-secret-fingerprint-001"))

        cert_der = b"sample-x509-certificate-der-payload"
        digest_hex = hashlib.sha256(cert_der).hexdigest()
        pins = parse_cert_pins(f"sha256:{digest_hex.upper()}, {'0'*64}")
        self.assertIn(normalize_cert_pin(digest_hex), pins)
        self.assertTrue(verify_cert_pin(cert_der, pins))
        self.assertFalse(verify_cert_pin(b"forged-mitm-cert-der", pins))

        ctx = build_tls12_ssl_context(verify_ssl=True)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    @unittest.skipUnless(has_cryptography(), "cryptography package not installed")
    def test_aes_gcm_field_encryption_roundtrip_and_tamper_detection(self) -> None:
        key = b"\x11" * 32
        secret_text = "TOTP-JBSWY3DPEHPK3PXP"
        encrypted = encrypt_sensitive_field(secret_text, key, prefer_dpapi=False)
        self.assertIsNotNone(encrypted)
        assert encrypted is not None
        from ogk_shared.crypto_utils import AES_GCM_PREFIX

        self.assertTrue(encrypted.startswith(AES_GCM_PREFIX))
        self.assertNotIn(secret_text, encrypted)
        self.assertEqual(decrypt_sensitive_field(encrypted, key), secret_text)

        # Flip last character of ciphertext -> GCM tag check fails
        corrupted = encrypted[:-1] + ("A" if encrypted[-1] != "A" else "B")
        with self.assertRaises(Exception):
            decrypt_sensitive_field(corrupted, key)


@unittest.skipUnless(
    _HAS_FULL_SERVER_STACK,
    "Full FastAPI/SQLAlchemy/Pydantic backend stack not installed in current container",
)
class SecurityPrivacyIntegrationTests(unittest.TestCase):
    def _create_test_env(self):
        from fastapi.testclient import TestClient

        from ogk_server.config import ServerSettings
        from ogk_server.database import DatabaseManager
        from ogk_server.main import create_server_app
        from ogk_shared.schemas import OfflineGraceMode

        tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(tmpdir.name)
        db_file = tmp_path / "server_security_audit.db"
        cfg = ServerSettings(
            OGK_ENV="test",
            OGK_SERVER_DB_URL=f"sqlite:///{db_file}",
            OGK_JWT_SECRET="integration-test-jwt-secret-key-32bytes!",
            OGK_FIELD_ENCRYPTION_KEY="integration-test-aes-key-seed-32bytes!",
            OGK_POLICY_SIGNING_SECRET="integration-test-hmac-secret-32bytes!!",
            OGK_PARENT_SESSION_MINUTES=720,
            OGK_DEVICE_ACCESS_TOKEN_MINUTES=15,
            OGK_COOKIE_SECURE=True,
            OGK_COOKIE_SAMESITE="lax",
            OGK_DEFAULT_PARENT_USERNAME="phuhuynh@ogk.local",
            OGK_DEFAULT_PARENT_PASSWORD="ParentSecurePassword123!",
            OGK_RETENTION_DAYS=90,
            OFFLINE_GRACE_DAYS=3,
            OFFLINE_GRACE_MODE=OfflineGraceMode.FAIL_OPEN,
        )
        dbm = DatabaseManager(cfg.db_url)
        app = create_server_app(settings=cfg, db_manager=dbm)
        client = TestClient(app, base_url="https://testserver")
        return tmpdir, cfg, dbm, app, client

    def test_cookie_session_csrf_origin_and_server_logout_revocation(self) -> None:
        tmpdir, cfg, dbm, _app, client = self._create_test_env()
        try:
            with client:
                login_resp = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": cfg.default_parent_username,
                        "password": cfg.default_parent_password,
                    },
                )
                self.assertEqual(login_resp.status_code, 200)
                login_json = login_resp.json()
                self.assertEqual(login_json["expiresIn"], 720 * 60)
                self.assertTrue(login_json["csrfToken"])

                set_cookie_headers = login_resp.headers.get_list("set-cookie")
                session_cookie_hdr = next(
                    h for h in set_cookie_headers if h.startswith("ogk_session=")
                )
                self.assertIn("HttpOnly", session_cookie_hdr)
                # Header đã đổi sang chữ thường nên chuỗi cần tìm cũng phải viết thường
                self.assertIn("samesite=lax", session_cookie_hdr.lower())
                self.assertIn("Max-Age=43200", session_cookie_hdr)

                csrf_token = login_json["csrfToken"]

                # Cookie-authenticated POST without X-CSRF-Token must be rejected (403)
                no_csrf = client.post(
                    "/api/v1/children",
                    json={"name": "Minh", "age": 8},
                )
                self.assertEqual(no_csrf.status_code, 403)

                # Mismatched Origin header must be rejected (403)
                bad_origin = client.post(
                    "/api/v1/children",
                    headers={
                        "X-CSRF-Token": csrf_token,
                        "Origin": "https://evil.example",
                    },
                    json={"name": "Minh", "age": 8},
                )
                self.assertEqual(bad_origin.status_code, 403)

                # Valid CSRF + matching origin succeeds
                ok_create = client.post(
                    "/api/v1/children",
                    headers={
                        "X-CSRF-Token": csrf_token,
                        "Origin": "https://testserver",
                    },
                    json={"name": "Minh", "age": 8},
                )
                self.assertEqual(ok_create.status_code, 201)

                # Logout revokes session server-side even if cookie/bearer is replayed
                bearer_token = login_json["token"]
                logout_resp = client.post(
                    "/api/v1/auth/logout",
                    headers={
                        "X-CSRF-Token": csrf_token,
                        "Origin": "https://testserver",
                    },
                )
                self.assertEqual(logout_resp.status_code, 200)

                replay_after_logout = client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {bearer_token}"},
                )
                self.assertEqual(replay_after_logout.status_code, 401)
        finally:
            tmpdir.cleanup()

    def test_rbac_anti_idor_1nm_revocation_wipe_and_audit(self) -> None:
        from ogk_server.models import (
            ActivityEventModel,
            AuditLogModel,
            ChildProfileModel,
            ParentUser,
        )
        from ogk_server.security import hash_password
        from ogk_server.services import purge_expired_server_records
        from ogk_shared.schemas import utc_iso, utc_now

        tmpdir, cfg, dbm, _app, client = self._create_test_env()
        try:
            with client:
                # Login as primary parent
                p1_login = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": cfg.default_parent_username,
                        "password": cfg.default_parent_password,
                    },
                )
                self.assertEqual(p1_login.status_code, 200)
                p1_headers = {"Authorization": f"Bearer {p1_login.json()['token']}"}

                # Create second child profile (1 parent : N children)
                child_b = client.post(
                    "/api/v1/children",
                    headers=p1_headers,
                    json={"name": "Bình", "age": 8},
                )
                self.assertEqual(child_b.status_code, 201)
                child_b_id = child_b.json()["id"]

                # Seed child-view, second parent, and admin roles for RBAC & anti-IDOR checks
                with dbm.SessionLocal() as db:
                    p2 = ParentUser(
                        id="parent-02",
                        username="otherparent@ogk.local",
                        email="otherparent@ogk.local",
                        password_hash=hash_password("OtherParentPass123!"),
                        full_name="Phụ Huynh 2",
                        role="parent",
                    )
                    child_viewer = ParentUser(
                        id="child-viewer-01",
                        username="binh-view@ogk.local",
                        email="binh-view@ogk.local",
                        password_hash=hash_password("ChildViewerPass123!"),
                        full_name="Bé Bình",
                        role="child-view",
                        child_id=child_b_id,
                    )
                    admin_user = ParentUser(
                        id="admin-01",
                        username="admin@ogk.local",
                        email="admin@ogk.local",
                        password_hash=hash_password("AdminSystemPass123!"),
                        full_name="Quản trị hệ thống",
                        role="admin",
                    )
                    db.add_all([p2, child_viewer, admin_user])
                    db.commit()

                # Pair two devices under child Bình (1:n:m)
                code_res = client.post(
                    "/api/v1/enrollment/codes",
                    headers=p1_headers,
                    json={
                        "deviceName": "Laptop-Binh",
                        "childName": "Bình",
                        "childAge": 8,
                        "childId": child_b_id,
                    },
                )
                self.assertEqual(code_res.status_code, 200)
                pair_res = client.post(
                    "/api/v1/enrollment/pair",
                    json={
                        "code": code_res.json()["code"],
                        "deviceFingerprint": "fp-binh-laptop-001",
                        "deviceName": "Laptop-Binh",
                    },
                )
                self.assertEqual(pair_res.status_code, 200)
                paired = pair_res.json()
                dev_id = paired["deviceId"]
                self.assertEqual(paired["childId"], child_b_id)
                self.assertEqual(paired["expiresIn"], 15 * 60)

                # Agent pushes strict 7-field activity events via batch sync
                agent_headers = {"Authorization": f"Bearer {paired['accessToken']}"}
                batch_resp = client.post(
                    "/api/v1/agent-sync/events/batch",
                    headers=agent_headers,
                    # BatchSyncRequest bắt buộc deviceId; ActivityEventSchema chỉ nhận đúng
                    # 7 trường (extra="forbid") nên không được gửi kèm idempotencyKey.
                    json={
                        "deviceId": dev_id,
                        "events": [],
                        "activityEvents": [
                            {
                                "ts": utc_now().isoformat(),
                                "device_id": dev_id,
                                "child_id": child_b_id,
                                "type": "domain_query",
                                "subject": "https://sub.olm.vn/toan/1?a=b",
                                "duration_sec": 0,
                                "policy_id": "pol-1",
                            }
                        ],
                    },
                )
                self.assertEqual(batch_resp.status_code, 200)

                # Verify SLD sanitization in DB
                with dbm.SessionLocal() as db:
                    ev_row = (
                        db.query(ActivityEventModel)
                        .filter(ActivityEventModel.device_id == dev_id)
                        .first()
                    )
                    self.assertIsNotNone(ev_row)
                    assert ev_row is not None
                    self.assertEqual(ev_row.subject, "olm.vn")

                # Update daily quota -> verify HMAC signature & audit log actorIp + old/new
                # Endpoint thật là PUT; body bắt buộc ageTier, hạn mức tách
                # thành weekdayLimitMinutes/weekendLimitMinutes.
                quota_resp = client.put(
                    f"/api/v1/devices/{dev_id}/age-profile",
                    headers=p1_headers,
                    json={
                        "ageTier": "6-8",
                        "childName": "Bình",
                        "childAge": 8,
                        "weekdayLimitMinutes": 75,
                    },
                )
                self.assertEqual(quota_resp.status_code, 200)
                snap = quota_resp.json()
                self.assertEqual(snap["weekdayLimitMinutes"], 75)
                self.assertTrue(snap["policySignature"])

                # Agent lấy chính sách qua /agent-sync/policy (không phải /devices/{id}/policy).
                policy_resp = client.get(
                    "/api/v1/agent-sync/policy",
                    headers=agent_headers,
                )
                self.assertEqual(policy_resp.status_code, 200)
                policy_json = policy_resp.json()
                self.assertTrue(
                    verify_policy_payload(
                        policy_json,
                        policy_json["policySignature"],
                        paired["policyHmacKey"],
                    )
                )

                # Verify audit entry contains actorIp, oldValue, newValue
                with dbm.SessionLocal() as db:
                    latest_audit = (
                        db.query(AuditLogModel)
                        .filter(AuditLogModel.device_id == dev_id)
                        .order_by(AuditLogModel.created_at.desc())
                        .first()
                    )
                    self.assertIsNotNone(latest_audit)
                    assert latest_audit is not None
                    self.assertTrue(latest_audit.actor_ip)
                    self.assertIsNotNone(latest_audit.new_value_json)

                # RBAC: child-view can read state/reports, blocked from mutating or admin
                cv_login = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": "binh-view@ogk.local",
                        "password": "ChildViewerPass123!",
                    },
                )
                cv_headers = {"Authorization": f"Bearer {cv_login.json()['token']}"}
                self.assertEqual(
                    client.get(
                        f"/api/v1/devices/{dev_id}/state", headers=cv_headers
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.put(
                        f"/api/v1/devices/{dev_id}/age-profile",
                        headers=cv_headers,
                        json={"ageTier": "6-8", "weekdayLimitMinutes": 240},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.get("/api/v1/admin/overview", headers=cv_headers).status_code,
                    403,
                )

                # RBAC: admin can read /api/v1/admin/overview
                adm_login = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": "admin@ogk.local",
                        "password": "AdminSystemPass123!",
                    },
                )
                adm_headers = {"Authorization": f"Bearer {adm_login.json()['token']}"}
                self.assertEqual(
                    client.get("/api/v1/admin/overview", headers=adm_headers).status_code,
                    200,
                )

                # Anti-IDOR: second parent cannot read or wipe first parent's child/device
                p2_login = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": "otherparent@ogk.local",
                        "password": "OtherParentPass123!",
                    },
                )
                p2_headers = {"Authorization": f"Bearer {p2_login.json()['token']}"}
                self.assertIn(
                    client.get(
                        f"/api/v1/devices/{dev_id}/state", headers=p2_headers
                    ).status_code,
                    (403, 404),
                )
                self.assertIn(
                    client.delete(
                        f"/api/v1/children/{child_b_id}/data", headers=p2_headers
                    ).status_code,
                    (403, 404),
                )

                # Wipe child data deletes server records simultaneously
                wipe_resp = client.delete(
                    f"/api/v1/children/{child_b_id}/data", headers=p1_headers
                )
                self.assertEqual(wipe_resp.status_code, 200)
                self.assertGreaterEqual(wipe_resp.json()["deletedActivityEvents"], 1)

                # 90-day retention auto-purge removes expired records cleanly
                with dbm.SessionLocal() as db:
                    old_ev = ActivityEventModel(
                        idempotency_key="old-retention-ev",
                        device_id=dev_id,
                        child_id=child_b_id,
                        ts=utc_iso(utc_now() - timedelta(days=95)),
                        type="domain_query",
                        subject="olm.vn",
                        duration_sec=0,
                        policy_id="pol-1",
                    )
                    db.add(old_ev)
                    db.commit()
                    purged = purge_expired_server_records(db, retention_days=90)
                    self.assertGreaterEqual(purged["deletedActivityEvents"], 1)

                # Revoking device removes access immediately and blocks token refresh
                rev_resp = client.delete(
                    f"/api/v1/devices/{dev_id}", headers=p1_headers
                )
                self.assertEqual(rev_resp.status_code, 200)
                self.assertEqual(
                    client.get(
                        "/api/v1/agent-sync/policy", headers=agent_headers
                    ).status_code,
                    401,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/enrollment/refresh",
                        json={
                            "deviceId": dev_id,
                            "refreshToken": paired["refreshToken"],
                        },
                    ).status_code,
                    401,
                )
        finally:
            tmpdir.cleanup()

    def test_agent_local_store_wipe_retention_and_tamper_state(self) -> None:
        from ogk_agent.local_store import AgentLocalStore
        from ogk_shared.schemas import utc_now

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "agent_cache.db"
            store = AgentLocalStore(db_path, encryption_key=b"\x22" * 32)
            try:
                store.enqueue_activity_event(
                    event_type="domain_query",
                    subject="https://sub.khoahoc.tv/bai-1?ref=home",
                    duration_sec=0,
                )
                store.enqueue_activity_event(
                    event_type="domain_query",
                    subject="olm.vn",
                    duration_sec=0,
                    occurred_at=(utc_now() - timedelta(days=95)).isoformat(),
                )
                purged = store.purge_expired_records(retention_days=90)
                self.assertEqual(purged["activityEventsDeleted"], 1)

                wiped = store.wipe_child_data()
                self.assertEqual(wiped["activityEventsDeleted"], 1)
                self.assertEqual(store.count_unsynced_events(), 0)

                # Tamper flag recorded cleanly
                store.record_signature_failure("Chữ ký HMAC chính sách bị sai lệch.")
                row = store.get_state_row()
                self.assertEqual(int(row["policy_signature_valid"]), 0)
            finally:
                store.close()

    @unittest.skipUnless(_HAS_UVICORN, "uvicorn not installed in current container")
    def test_anti_stealth_and_visible_indicator_guard(self) -> None:
        from ogk_agent.config import AgentSettings
        from ogk_agent.windows_service import enforce_anti_stealth_and_privileges

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = AgentSettings(
                OGK_AGENT_DB_PATH=str(Path(tmpdir) / "agent.db"),
                OGK_REQUIRE_VISIBLE_INDICATOR=True,
            )
            with self.assertRaises(SystemExit):
                enforce_anti_stealth_and_privileges(cfg, argv=["ogk-agent", "--stealth"])
            with self.assertRaises(SystemExit):
                enforce_anti_stealth_and_privileges(cfg, argv=["ogk-agent", "--hidden"])
            with self.assertRaises(SystemExit):
                enforce_anti_stealth_and_privileges(
                    cfg, argv=["ogk-agent"], indicator_available=False
                )
            # Valid launch with visible indicator succeeds
            enforce_anti_stealth_and_privileges(
                cfg, argv=["ogk-agent"], indicator_available=True
            )


if __name__ == "__main__":
    unittest.main()

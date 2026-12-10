from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.security import compute_totp_code
from tests.test_stage2e_licensing_apis import (
    DeviceClientSim,
    _admin_login_with_mfa,
    _get_challenge,
    stage2e_env,  # noqa: F401
)


def test_dashboard_static_routes_csp_and_no_secret_storage(stage2e_env):
    client, _app, _engine = stage2e_env

    html = client.get("/admin")
    assert html.status_code == 200
    assert "text/html" in html.headers["content-type"]
    assert "script-src 'self'" in html.headers["content-security-policy"]
    assert "Comma Answer" in html.text

    css = client.get("/admin/assets/styles.css")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]

    js = client.get("/admin/assets/app.js")
    assert js.status_code == 200
    assert "localStorage." not in js.text
    assert "localStorage[" not in js.text
    assert "sessionStorage." not in js.text
    assert "sessionStorage[" not in js.text
    assert "supabase" not in js.text.lower()

    bad_asset = client.get("/admin/assets/secret.env")
    assert bad_asset.status_code == 404


def test_dashboard_operations_across_super_admin_and_support_admin(stage2e_env):
    client, app, _engine = stage2e_env
    super_csrf, super_secret = _admin_login_with_mfa(client, "super@example.com", "K9x!Qp2#Lm8$Zv4R")

    # Create support_admin
    sup_create = client.post(
        "/v1/admin/admins",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "support@example.com", "password": "T7w@Mn3%Vx9&Bc2Y", "role": "support_admin"},
    )
    assert sup_create.status_code == 201

    # Create, edit, block/suspend, and reactivate user
    u_create = client.post(
        "/v1/admin/users",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "bob@example.com", "full_name": "Bob Smith"},
    )
    assert u_create.status_code == 201
    user_id = u_create.json()["id"]

    u_edit = client.patch(
        f"/v1/admin/users/{user_id}",
        headers={"X-CSRF-Token": super_csrf},
        json={"full_name": "Robert Smith", "notes": "Enterprise customer"},
    )
    assert u_edit.status_code == 200
    assert u_edit.json()["full_name"] == "Robert Smith"
    assert u_edit.json()["notes"] == "Enterprise customer"

    u_susp = client.post(f"/v1/admin/users/{user_id}/suspend", headers={"X-CSRF-Token": super_csrf})
    assert u_susp.status_code == 200
    assert u_susp.json()["status"] == "suspended"

    u_act = client.post(f"/v1/admin/users/{user_id}/activate", headers={"X-CSRF-Token": super_csrf})
    assert u_act.status_code == 200
    assert u_act.json()["status"] == "active"

    # Generate license, bind device, suspend & reactivate license, step-up MFA reset device
    lic_res = client.post(
        "/v1/admin/licenses",
        headers={"X-CSRF-Token": super_csrf},
        json={"user_id": user_id, "offline_grace_hours": 48},
    )
    assert lic_res.status_code == 201
    act_key = lic_res.json()["activation_key"]
    key_id = lic_res.json()["key_id"]
    lic_id = lic_res.json()["id"]

    dev = DeviceClientSim("BOB-PC")
    ts = int(datetime.now(timezone.utc).timestamp())
    nonce = _get_challenge(client, "activate", key_id=key_id)
    assert (
        client.post(
            "/v1/licenses/activate",
            json={
                "activation_key": act_key,
                "nonce": nonce,
                "timestamp_utc": ts,
                "device_public_key_spki": dev.spki_b64,
                "key_storage_kind": "tpm_ksp",
                "signature": dev.sign_challenge(purpose="activate", nonce=nonce, key_id=key_id, ts=ts),
            },
        ).status_code
        == 200
    )

    assert (
        client.post(
            f"/v1/admin/licenses/{lic_id}/suspend",
            headers={"X-CSRF-Token": super_csrf},
            json={"reason": "Temporary hold"},
        ).status_code
        == 200
    )
    react_res = client.post(
        f"/v1/admin/licenses/{lic_id}/reactivate",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Hold cleared"},
    )
    assert react_res.status_code == 200
    assert react_res.json()["status"] == "active"

    # Step-up MFA rejection on bad TOTP code during device reset
    bad_reset = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Laptop replacement", "totp_code": "000000"},
    )
    assert bad_reset.status_code == 401

    ok_reset = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Laptop replacement", "totp_code": compute_totp_code(super_secret)},
    )
    assert ok_reset.status_code == 200
    assert ok_reset.json()["reset_count"] == 1

    # Overview & security-settings
    ov = client.get("/v1/admin/overview")
    assert ov.status_code == 200
    assert ov.json()["total_users"] == 1
    assert ov.json()["active_licenses"] == 1
    assert ov.json()["registered_devices"] == 0

    sec = client.get("/v1/admin/security-settings")
    assert sec.status_code == 200
    assert sec.json()["offline_grace_hours"] == 48
    assert sec.json()["gemini_mode"] == "BYOK"

    # support_admin permissions check
    with TestClient(app) as sup_client:
        sup_csrf, _ = _admin_login_with_mfa(sup_client, "support@example.com", "T7w@Mn3%Vx9&Bc2Y")
        assert sup_client.get("/v1/admin/overview").status_code == 200
        assert sup_client.get("/v1/admin/users").status_code == 200
        assert sup_client.get("/v1/admin/licenses").status_code == 200
        assert sup_client.get("/v1/admin/devices").status_code == 200
        assert sup_client.get("/v1/admin/events").status_code == 200
        assert sup_client.get("/v1/admin/security-settings").status_code == 200

        # Server-side RBAC blocks mutations even if UI buttons were forced
        assert (
            sup_client.patch(
                f"/v1/admin/users/{user_id}",
                headers={"X-CSRF-Token": sup_csrf},
                json={"full_name": "Hacked"},
            ).status_code
            == 403
        )
        assert (
            sup_client.post(
                f"/v1/admin/users/{user_id}/suspend",
                headers={"X-CSRF-Token": sup_csrf},
            ).status_code
            == 403
        )
        assert (
            sup_client.post(
                f"/v1/admin/licenses/{lic_id}/reactivate",
                headers={"X-CSRF-Token": sup_csrf},
                json={"reason": "Unauthorized"},
            ).status_code
            == 403
        )
        assert (
            sup_client.post(
                f"/v1/admin/licenses/{lic_id}/reset-device",
                headers={"X-CSRF-Token": sup_csrf},
                json={"reason": "Unauthorized", "totp_code": "123456"},
            ).status_code
            == 403
        )

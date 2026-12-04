from datetime import datetime, timezone
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from passguard.control.app import create_app
from passguard.control.repository import ControlError, Identity, LoginResult
from passguard.control.security import COOKIE_NAME, COOKIE_PATH, SecuritySettings
from passguard.vault_client import VaultUnavailable, VaultVersionConflict


PREFIX = COOKIE_PATH
TOKEN = "unit-session-identifier-never-return"
CSRF = "unit-csrf-token"


def make_client(role="admin"):
    user = {"id": uuid4(), "username": "unit_user", "role": role, "active": True,
            "created_at": datetime.now(timezone.utc), "password_hash": "unit-private-hash"}
    identity = Identity(user, CSRF, "unit-session-digest")
    repo, vault = Mock(), Mock()
    repo.authenticate.side_effect = lambda token: identity if token == TOKEN else None
    repo.login.return_value = LoginResult(user, TOKEN, CSRF)
    repo.users.return_value = [user]
    repo.create_user.return_value = user
    repo.update_user.return_value = user
    repo.audit_events.return_value = []
    vault.database_role.return_value = {"id": "demo-db", "type": "database-password"}
    app = create_app(repo, vault, SecuritySettings(), probe=lambda: True)
    client = TestClient(app, base_url="http://127.0.0.1:8000")
    client.cookies.set(COOKIE_NAME, TOKEN, path=COOKIE_PATH)
    return client, repo, vault


@pytest.mark.parametrize("role,path,expected", [
    ("admin", "/users", 200), ("operator", "/users", 403), ("auditor", "/users", 403),
    ("admin", "/audit", 200), ("operator", "/audit", 403), ("auditor", "/audit", 200),
    ("operator", "/secrets", 200), ("auditor", "/secrets", 200),
])
def test_read_permissions(role, path, expected):
    client, _, _ = make_client(role)
    with client:
        response = client.get(PREFIX + path)
        assert response.status_code == expected
        assert "unit-private-hash" not in response.text


@pytest.mark.parametrize("role,expected", [("admin", 200), ("operator", 200), ("auditor", 403)])
def test_only_operators_and_admins_can_start_a_service_check(role, expected):
    client, repo, _ = make_client(role)
    with client:
        response = client.post(PREFIX + "/checks/demo", headers={"X-CSRF-Token": CSRF})
        assert response.status_code == expected
        if expected == 200:
            assert response.json() == {"status": "ready"}


@pytest.mark.parametrize("role", ["operator", "auditor"])
def test_non_admin_cannot_rotate_even_with_a_valid_csrf_token(role):
    client, repo, vault = make_client(role)
    with client:
        response = client.post(PREFIX + "/secrets/demo-db/rotate", headers={"X-CSRF-Token": CSRF},
                               json={"idempotency_key": str(uuid4())})
        assert response.status_code == 403
        repo.begin_rotation.assert_not_called()
        vault.rotate_database_password.assert_not_called()


@pytest.mark.parametrize("provided", [None, "unit-forged-csrf"])
def test_csrf_is_required_before_state_changes(provided):
    client, repo, _ = make_client()
    with client:
        response = client.post(PREFIX + "/users", headers={"X-CSRF-Token": provided} if provided else {},
                               json={"username": "new_user", "password": "unit-password-long-enough", "role": "operator"})
        assert response.status_code == 403
        assert response.json()["code"] == "csrf_failed"
        repo.create_user.assert_not_called()


def test_anonymous_access_is_rejected():
    client, repo, _ = make_client()
    client.cookies.clear()
    with client:
        assert client.get(PREFIX + "/users").status_code == 401


def test_login_uses_scoped_httponly_cookie_and_response_models_hide_hashes():
    client, _, _ = make_client()
    with client:
        response = client.post(PREFIX + "/auth/login", json={"username": "unit_user", "password": "unit-password"})
        assert response.status_code == 200
        cookie = response.headers["set-cookie"]
        assert "HttpOnly" in cookie and "SameSite=strict" in cookie
        assert f"Path={COOKIE_PATH}" in cookie
        assert TOKEN not in response.text and "unit-private-hash" not in response.text
        assert response.json()["csrf_token"] == CSRF


def test_cross_origin_login_is_rejected_before_verifying_credentials():
    client, repo, _ = make_client()
    with client:
        response = client.post(PREFIX + "/auth/login", headers={"Origin": "https://untrusted.invalid"},
                               json={"username": "unit_user", "password": "unit-password"})
        assert response.status_code == 403
        repo.login.assert_not_called()


def test_validation_errors_do_not_echo_passwords_or_request_inputs():
    client, repo, _ = make_client()
    with client:
        response = client.post(PREFIX + "/users", headers={"X-CSRF-Token": CSRF},
                               json={"username": "new_user", "password": "sensitive", "role": "operator"})
        assert response.status_code == 422
        assert "sensitive" not in response.text and '"input"' not in response.text
        repo.create_user.assert_not_called()


def test_existing_operation_is_not_rotated_twice():
    client, repo, vault = make_client()
    operation_id = uuid4()
    first = {"id": operation_id, "status": "in_progress"}
    done = {"id": operation_id, "status": "succeeded"}
    repo.begin_rotation.side_effect = [(first, True), (done, False)]
    repo.finish_rotation.return_value = done
    with client:
        for _ in range(2):
            response = client.post(PREFIX + "/secrets/demo-db/rotate", headers={"X-CSRF-Token": CSRF},
                                   json={"idempotency_key": str(operation_id)})
            assert response.status_code == 200
        assert response.json()["replayed"] is True
        vault.rotate_database_password.assert_called_once_with("demo-db")


def test_uncertain_vault_result_is_not_reported_as_success():
    client, repo, vault = make_client()
    operation_id = uuid4()
    repo.begin_rotation.return_value = ({"id": operation_id, "status": "in_progress"}, True)
    vault.rotate_database_password.side_effect = VaultUnavailable("unit-sensitive-provider-message")
    repo.finish_rotation.return_value = {"id": operation_id, "status": "unknown"}
    with client:
        response = client.post(PREFIX + "/secrets/demo-db/rotate", headers={"X-CSRF-Token": CSRF},
                               json={"idempotency_key": str(operation_id)})
        assert response.status_code == 502
        assert response.json()["operation"]["status"] == "unknown"
        assert "unit-sensitive" not in response.text


def test_password_change_and_logout_clear_the_scoped_cookie():
    client, repo, _ = make_client()
    with client:
        response = client.post(PREFIX + "/auth/password", headers={"X-CSRF-Token": CSRF},
                               json={"current_password": "unit-current", "new_password": "unit-new-password-long"})
        assert response.status_code == 204
        assert "Max-Age=0" in response.headers["set-cookie"]
        repo.change_password.assert_called_once()


def test_service_secret_writes_return_and_audit_only_metadata():
    client, repo, vault = make_client()
    name = "store-smtp"
    value = uuid4().hex
    updated = datetime.now(timezone.utc)
    vault.write_service_secret.side_effect = [
        {"name": name, "version": version, "updated_at": updated, "value": value}
        for version in (1, 2)
    ]
    vault.service_secret_names.return_value = [name]
    vault.service_secret_metadata.return_value = {"name": name, "version": 2, "updated_at": updated, "value": value}
    headers = {"X-CSRF-Token": CSRF}
    path = PREFIX + "/secrets/kv"
    with client:
        created = client.post(path, headers=headers, json={"name": name, "value": value})
        assert created.status_code == 201
        replaced = client.patch(f"{path}/{name}", headers=headers, json={"value": value, "expected_version": 1})
        assert replaced.status_code == 200
        assert client.get(path).json() == {"items": [name]}
        details = client.get(f"{path}/{name}")
        assert details.status_code == 200
        assert details.json() == replaced.json()
        for response, version in ((created, 1), (replaced, 2)):
            assert response.headers["cache-control"] == "no-store"
            assert response.json()["version"] == version
            assert set(response.json()) == {"name", "version", "updated_at"}
    first, second = [call.args for call in vault.write_service_secret.call_args_list]
    assert first[0] == second[0] == name
    assert first[1].get_secret_value() == second[1].get_secret_value() == value
    assert (first[2], second[2]) == (0, 1)
    assert value not in str(repo.audit.call_args_list)
    assert [call.args[1:3] for call in repo.audit.call_args_list] == [
        ("secrets.kv.create", "started"), ("secrets.kv.create", "success"),
        ("secrets.kv.update", "started"), ("secrets.kv.update", "success"),
    ]


@pytest.mark.parametrize("role,header", [("operator", CSRF), ("auditor", CSRF), ("admin", "invalid")])
def test_service_secret_writes_require_admin_and_csrf(role, header):
    client, _, vault = make_client(role)
    vault.service_secret_names.return_value = ["store-smtp"]
    path = PREFIX + "/secrets/kv"
    headers = {"X-CSRF-Token": header}
    with client:
        assert client.get(path).status_code == 200
        assert client.post(path, headers=headers, json={"name": "store-smtp", "value": "synthetic"}).status_code == 403
        assert client.patch(path + "/store-smtp", headers=headers, json={"value": "synthetic", "expected_version": 1}).status_code == 403
    vault.write_service_secret.assert_not_called()


def test_conflicting_service_secret_write_and_invalid_name_are_safe():
    client, repo, vault = make_client()
    value = uuid4().hex
    vault.write_service_secret.side_effect = VaultVersionConflict(value)
    path = PREFIX + "/secrets/kv"
    headers = {"X-CSRF-Token": CSRF}
    with client:
        rejected = client.post(path, headers=headers, json={"name": "../other", "value": value})
        assert rejected.status_code == 422 and value not in rejected.text
        existing = client.post(path, headers=headers, json={"name": "store-smtp", "value": value})
        assert existing.status_code == 409 and existing.json()["code"] == "service_secret_exists"
        stale = client.patch(path + "/store-smtp", headers=headers, json={"value": value, "expected_version": 1})
        assert stale.status_code == 409 and stale.json()["code"] == "service_secret_conflict"
        assert value not in existing.text and value not in stale.text
    assert vault.write_service_secret.call_count == 2
    assert value not in str(repo.audit.call_args_list)


def test_service_secret_reveal_requires_confirmation_and_audits_metadata():
    client, repo, vault = make_client()
    name = "1"
    saved_value = uuid4().hex
    panel_password = uuid4().hex
    headers = {"X-CSRF-Token": CSRF}
    path = PREFIX + f"/secrets/kv/{name}/reveal"
    vault.read_service_secret.return_value = (2, SecretStr(saved_value))
    with client:
        repo.confirm_secret_access.side_effect = ControlError(400, "invalid_current_password", "Пароль от PassGuard не принят.")
        denied = client.post(path, headers=headers, json={"password": panel_password})
        assert denied.status_code == 400
        assert panel_password not in denied.text and saved_value not in denied.text
        vault.read_service_secret.assert_not_called()

        repo.confirm_secret_access.side_effect = None
        shown = client.post(path, headers=headers, json={"password": panel_password})
        assert shown.status_code == 200
        assert shown.headers["cache-control"] == "no-store"
        assert shown.json() == {"version": 2, "value": saved_value}
    assert repo.confirm_secret_access.call_args.args[1:] == (panel_password, name)
    vault.read_service_secret.assert_called_once_with(name)
    assert repo.audit.call_args.args[1:] == ("secrets.kv.reveal", "success", {"secret_id": name, "version": 2})


@pytest.mark.parametrize("role,csrf", [("operator", CSRF), ("auditor", CSRF), ("admin", "invalid")])
def test_service_secret_reveal_checks_role_and_csrf_before_confirmation(role, csrf):
    client, repo, vault = make_client(role)
    with client:
        response = client.post(PREFIX + "/secrets/kv/1/reveal", headers={"X-CSRF-Token": csrf}, json={"password": "synthetic"})
    assert response.status_code == 403
    repo.confirm_secret_access.assert_not_called()
    vault.read_service_secret.assert_not_called()

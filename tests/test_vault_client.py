import json

import httpx
import pytest
from pydantic import SecretStr

from passguard.vault_client import VaultClient, VaultDenied, VaultSecretNotFound, VaultUnavailable, VaultVersionConflict


def client(settings, handler):
    return VaultClient(
        settings.vault_addr,
        settings.ca_file,
        settings.identity_dir,
        transport=httpx.MockTransport(handler),
    )


def login_response(token="unit-token"):
    return httpx.Response(200, json={"auth": {"client_token": token, "lease_duration": 300}})


def test_service_secret_requests_use_distinct_metadata_and_cas_write_paths(settings):
    timestamp = "2026-12-04T10:00:00.123456789Z"
    value = SecretStr(" synthetic \n")
    requests = []

    def handler(request):
        path = request.url.path
        if path.endswith("/login"):
            return login_response()
        requests.append((request.method, path))
        if request.method == "LIST":
            return httpx.Response(200, json={"data": {"keys": ["folders/", "store-smtp"]}})
        if request.method == "GET":
            return httpx.Response(200, json={"data": {"current_version": 1, "updated_time": timestamp}})
        assert json.loads(request.content) == {"data": {"value": value.get_secret_value()}, "options": {"cas": 1}}
        return httpx.Response(200, json={"data": {"version": 2, "created_time": timestamp}})

    vault = client(settings, handler)
    try:
        assert vault.service_secret_names() == ["store-smtp"]
        assert vault.service_secret_metadata("store-smtp")["version"] == 1
        assert vault.write_service_secret("store-smtp", value, 1)["version"] == 2
        assert requests == [
            ("LIST", "/v1/passguard-kv/metadata/"), ("GET", "/v1/passguard-kv/metadata/store-smtp"),
            ("POST", "/v1/passguard-kv/data/store-smtp"),
        ]
    finally:
        vault.close()


def test_empty_service_secret_list_and_cas_conflict_are_distinguished(settings):
    def handler(request):
        if request.url.path.endswith("/login"):
            return login_response()
        if request.method == "LIST":
            return httpx.Response(404, json={"errors": []})
        return httpx.Response(400, json={"errors": ["check-and-set parameter did not match the current version"]})

    vault = client(settings, handler)
    try:
        assert vault.service_secret_names() == []
        with pytest.raises(VaultVersionConflict):
            vault.write_service_secret("store-smtp", SecretStr("synthetic"), 0)
    finally:
        vault.close()


def test_read_service_secret_fetches_the_latest_value_and_handles_deleted_version(settings):
    results = iter([
        httpx.Response(200, json={"data": {"data": {"value": "synthetic-stored-value"}, "metadata": {"version": 2}}}),
        httpx.Response(404, json={"data": {"data": None, "metadata": {"version": 2, "destroyed": True}}}),
    ])

    def handler(request):
        if request.url.path.endswith("/login"):
            return login_response()
        assert str(request.url.path) == "/v1/passguard-kv/data/1"
        assert request.method == "GET" and not request.url.query
        return next(results)

    vault = client(settings, handler)
    try:
        version, value = vault.read_service_secret("1")
        assert version == 2 and value.get_secret_value() == "synthetic-stored-value"
        assert "synthetic-stored-value" not in repr(value)
        with pytest.raises(VaultSecretNotFound):
            vault.read_service_secret("1")
    finally:
        vault.close()


def test_authentication_is_cached_and_credential_repr_is_safe(settings):
    logins = []

    def handler(request):
        if request.url.path.endswith("/login"):
            logins.append(request)
            return login_response()
        assert request.headers["X-Vault-Token"] == "unit-token"
        return httpx.Response(200, json={"data": {"username": "demo_reader", "password": "unit-value-never-log"}})

    vault = client(settings, handler)
    try:
        first = vault.database_credentials()
        second = vault.database_credentials()
        assert len(logins) == 1
        assert first.password.get_secret_value() == second.password.get_secret_value()
        assert "unit-value-never-log" not in repr(first)
    finally:
        vault.close()


def test_revoked_token_triggers_one_reauthentication(settings):
    logins = 0
    reads = 0

    def handler(request):
        nonlocal logins, reads
        if request.url.path.endswith("/login"):
            logins += 1
            return login_response(f"token-{logins}")
        reads += 1
        if reads == 1:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        assert request.headers["X-Vault-Token"] == "token-2"
        return httpx.Response(200, json={"data": {"username": "demo_reader", "password": "unit-replacement"}})

    vault = client(settings, handler)
    try:
        vault.database_credentials()
        assert logins == 2
        assert reads == 2
    finally:
        vault.close()


def test_expired_token_is_refreshed(settings):
    logins = 0

    def handler(request):
        nonlocal logins
        if request.url.path.endswith("/login"):
            logins += 1
            return login_response()
        return httpx.Response(200, json={"data": {"username": "demo_reader", "password": "unit-current"}})

    vault = client(settings, handler)
    try:
        vault.database_credentials()
        vault._expires_at = 0
        vault.database_credentials()
        assert logins == 2
    finally:
        vault.close()


def test_forbidden_rotation_stops_after_one_retry_and_hides_response(settings):
    attempts = []

    def handler(request):
        if request.url.path.endswith("/login"):
            return login_response()
        attempts.append(request)
        return httpx.Response(403, text="unit-value-must-stay-hidden")

    vault = client(settings, handler)
    try:
        with pytest.raises(VaultDenied) as error:
            vault.rotate_database_password()
        assert len(attempts) == 2
        assert "unit-value-must-stay-hidden" not in str(error.value)
    finally:
        vault.close()


@pytest.mark.parametrize("response", [
    httpx.Response(500, text="unit-sensitive-error"),
    httpx.Response(200, text="unit-sensitive-invalid-json"),
    httpx.Response(200, json={"data": {"password": "unit-sensitive-incomplete"}}),
])
def test_bad_credential_response_is_sanitized(settings, response):
    def handler(request):
        return login_response() if request.url.path.endswith("/login") else response

    vault = client(settings, handler)
    try:
        with pytest.raises(VaultUnavailable) as error:
            vault.database_credentials()
        assert "unit-sensitive" not in str(error.value)
    finally:
        vault.close()


def test_transport_errors_are_sanitized(settings):
    def handler(request):
        raise httpx.ConnectError("unit-sensitive-network-error")

    vault = client(settings, handler)
    try:
        with pytest.raises(VaultUnavailable) as error:
            vault.database_credentials()
        assert "unit-sensitive" not in str(error.value)
    finally:
        vault.close()


def test_plain_http_is_rejected(settings):
    with pytest.raises(ValueError, match="HTTPS"):
        VaultClient("http://vault:8200", settings.ca_file, settings.identity_dir)

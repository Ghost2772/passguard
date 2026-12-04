from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import re
import ssl
import threading
import time
from typing import Any

import httpx
from pydantic import SecretStr


SERVICE_SECRETS_MOUNT = "passguard-kv"
SERVICE_SECRET_NAME_PATTERN = r"[a-z0-9][a-z0-9_-]{0,63}"


class VaultError(Exception):
    """Errors deliberately omit Vault response bodies and credentials."""


class VaultDenied(VaultError):
    pass


class VaultUnavailable(VaultError):
    pass


class VaultSecretNotFound(VaultError):
    pass


class VaultVersionConflict(VaultError):
    pass


@dataclass(frozen=True)
class DatabaseCredentials:
    username: str
    password: SecretStr = field(repr=False)


class VaultClient:
    def __init__(
        self,
        addr: str,
        ca_file: Path,
        identity_dir: Path,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not addr.startswith("https://"):
            raise ValueError("Vault requires HTTPS")
        context = ssl.create_default_context(cafile=str(ca_file))
        self._http = httpx.Client(
            base_url=addr,
            verify=context,
            timeout=5,
            trust_env=False,
            transport=transport,
        )
        self._identity_dir = identity_dir
        self._token = SecretStr("")
        self._expires_at = 0.0
        self._lock = threading.RLock()

    def _login(self) -> None:
        try:
            role_id = (self._identity_dir / "role_id").read_text().strip()
            secret_id = (self._identity_dir / "secret_id").read_text().strip()
            if not role_id or not secret_id:
                raise ValueError("Empty identity")
            response = self._http.post(
                "/v1/auth/approle/login",
                json={"role_id": role_id, "secret_id": secret_id},
            )
        except (OSError, ValueError, httpx.HTTPError):
            raise VaultUnavailable("Vault authentication is unavailable") from None
        if response.status_code in (400, 403):
            raise VaultDenied("Vault identity was rejected")
        if response.status_code != 200:
            raise VaultUnavailable("Vault authentication is unavailable")
        try:
            auth = response.json()["auth"]
            token = auth["client_token"]
            ttl = int(auth["lease_duration"])
            if not isinstance(token, str) or not token or ttl <= 0:
                raise ValueError("Invalid authentication response")
            self._token = SecretStr(token)
            self._expires_at = time.monotonic() + max(0, ttl - 5)
        except (KeyError, TypeError, ValueError):
            raise VaultUnavailable("Vault authentication response is invalid") from None

    def request(self, method: str, path: str, *, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            for attempt in range(2):
                if time.monotonic() >= self._expires_at:
                    self._login()
                try:
                    response = self._http.request(
                        method,
                        f"/v1/{path}",
                        headers={"X-Vault-Token": self._token.get_secret_value()},
                        json=payload,
                    )
                except httpx.HTTPError:
                    raise VaultUnavailable("Vault is unavailable") from None
                if response.status_code == 403:
                    self._expires_at = 0.0
                    if attempt == 0:
                        continue
                    raise VaultDenied("Vault policy denied the operation")
                if response.status_code not in (200, 204):
                    if path.startswith(SERVICE_SECRETS_MOUNT + "/"):
                        self._check_service_secret_error(response)
                    raise VaultUnavailable("Vault operation failed")
                if response.status_code == 204:
                    return {}
                try:
                    result = response.json()
                    if not isinstance(result, dict):
                        raise ValueError("Invalid response")
                    return result
                except ValueError:
                    raise VaultUnavailable("Vault response is invalid") from None
        raise VaultUnavailable("Vault operation failed")

    @staticmethod
    def _role_name(name: str) -> str:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", name):
            raise ValueError("Invalid Vault database role name")
        return name

    def database_credentials(self, role: str = "demo-db") -> DatabaseCredentials:
        payload = self.request("GET", "database/static-creds/" + self._role_name(role))
        try:
            username = payload["data"]["username"]
            password = payload["data"]["password"]
            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError("Invalid credentials")
            if not username or not password:
                raise ValueError("Empty credentials")
            return DatabaseCredentials(username, SecretStr(password))
        except (KeyError, TypeError, ValueError):
            raise VaultUnavailable("Vault credentials response is invalid") from None

    def rotate_database_password(self, role: str = "demo-db") -> None:
        self.request("POST", "database/rotate-role/" + self._role_name(role))

    def database_role(self, role: str = "demo-db") -> dict[str, Any]:
        payload = self.request("GET", "database/static-roles/" + self._role_name(role))
        data = payload.get("data")
        if not isinstance(data, dict):
            raise VaultUnavailable("Vault role response is invalid")
        # Explicit allowlist; no credentials or raw connection configuration.
        return {"id": role, "type": "database-password", "username": data.get("username"),
                "rotation_period_seconds": data.get("rotation_period")}

    @staticmethod
    def _check_service_secret_error(response: httpx.Response) -> None:
        try:
            payload = response.json()
            errors = payload.get("errors")
        except (ValueError, AttributeError):
            return
        if response.status_code == 404 and (errors == [] or isinstance(payload.get("data"), dict)):
            raise VaultSecretNotFound("Vault secret was not found")
        if response.status_code == 400 and isinstance(errors, list) and (
            "check-and-set parameter did not match the current version" in errors
        ):
            raise VaultVersionConflict("Vault secret version has changed")

    @staticmethod
    def _service_secret_path(section: str, name: str) -> str:
        if not re.fullmatch(SERVICE_SECRET_NAME_PATTERN, name):
            raise ValueError("Invalid Vault secret name")
        return f"{SERVICE_SECRETS_MOUNT}/{section}/{name}"

    def service_secret_names(self) -> list[str]:
        try:
            result = self.request("LIST", f"{SERVICE_SECRETS_MOUNT}/metadata/")
        except VaultSecretNotFound:
            return []
        try:
            keys = result["data"]["keys"]
            if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
                raise ValueError("Invalid secret names")
            return sorted(key for key in keys if re.fullmatch(SERVICE_SECRET_NAME_PATTERN, key))
        except (KeyError, TypeError, ValueError):
            raise VaultUnavailable("Vault secret names response is invalid") from None

    @staticmethod
    def _service_secret_metadata(name: str, result: dict, version_key: str, time_key: str) -> dict[str, Any]:
        try:
            version = result["data"][version_key]
            updated_at = datetime.fromisoformat(result["data"][time_key])
            if type(version) is not int or version < 1 or updated_at.tzinfo is None:
                raise ValueError("Invalid secret metadata")
            return {"name": name, "version": version, "updated_at": updated_at}
        except (KeyError, TypeError, ValueError):
            raise VaultUnavailable("Vault secret metadata response is invalid") from None

    def service_secret_metadata(self, name: str) -> dict[str, Any]:
        result = self.request("GET", self._service_secret_path("metadata", name))
        return self._service_secret_metadata(name, result, "current_version", "updated_time")

    def read_service_secret(self, name: str) -> tuple[int, SecretStr]:
        result = self.request("GET", self._service_secret_path("data", name))
        try:
            version = result["data"]["metadata"]["version"]
            value = result["data"]["data"]["value"]
            if type(version) is not int or version < 1 or not isinstance(value, str) or not value:
                raise ValueError("Invalid secret version or value")
            return version, SecretStr(value)
        except (KeyError, TypeError, ValueError):
            raise VaultUnavailable("Vault secret response is invalid") from None

    def write_service_secret(self, name: str, value: SecretStr, expected_version: int) -> dict[str, Any]:
        result = self.request("POST", self._service_secret_path("data", name), payload={
            "data": {"value": value.get_secret_value()}, "options": {"cas": expected_version},
        })
        return self._service_secret_metadata(name, result, "version", "created_time")

    def close(self) -> None:
        self._http.close()

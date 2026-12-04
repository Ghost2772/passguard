"""Configure the KV v2 mount and control policy in the existing Vault."""

from pathlib import Path
import sys

from scripts.common import api, load_recovery, unseal, vault_http, wait_for_vault
from scripts.maintenance import temporary_root
from passguard.vault_client import SERVICE_SECRETS_MOUNT


def configure_service_secrets(client, token: str) -> None:
    mount = api(client, "GET", "sys/mounts", token=token).get(SERVICE_SECRETS_MOUNT + "/")
    if mount is None:
        api(client, "POST", f"sys/mounts/{SERVICE_SECRETS_MOUNT}", token=token, payload={
            "type": "kv", "options": {"version": "2"},
        })
    elif mount.get("type") != "kv" or (mount.get("options") or {}).get("version") != "2":
        raise RuntimeError(f"Путь {SERVICE_SECRETS_MOUNT}/ занят другим модулем Vault")

    path = f"{SERVICE_SECRETS_MOUNT}/config"
    config = api(client, "GET", path, token=token)["data"]
    if not config["cas_required"]:
        api(client, "POST", path, token=token, payload={
            "cas_required": True,
            "max_versions": config["max_versions"],
            "delete_version_after": config["delete_version_after"],
        })

    policy = (Path(__file__).resolve().parents[1] / "infra/vault/policies/control.hcl").read_text()
    api(client, "PUT", "sys/policies/acl/control", token=token, payload={"policy": policy})


def main() -> None:
    try:
        recovery = load_recovery()
        if not recovery.get("bootstrap_complete"):
            raise RuntimeError("Сначала заверши первоначальный scripts.bootstrap")
        with vault_http() as client:
            wait_for_vault(client)
            unseal(client, recovery)
            with temporary_root(client, recovery) as token:
                configure_service_secrets(client, token)
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        message = str(error) if isinstance(error, RuntimeError) else "Не удалось настроить хранилище секретов сервисов."
        print(message, file=sys.stderr)
        raise SystemExit(1) from None
    print(f"Хранилище {SERVICE_SECRETS_MOUNT}/ готово. Временный root-токен отозван.")


if __name__ == "__main__":
    main()

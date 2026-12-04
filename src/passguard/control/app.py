from contextlib import asynccontextmanager
import os
from threading import Lock
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Cookie, Depends, FastAPI, Header, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import httpx
from pydantic import SecretStr
from starlette.concurrency import run_in_threadpool

from passguard.config import Settings
from passguard.database import DatabaseUnavailable
from passguard.vault_client import (
    VaultClient, VaultDenied, VaultError, VaultSecretNotFound, VaultUnavailable, VaultVersionConflict,
)
from passguard.control.models import AuthView, ChangePasswordRequest, CreateUserRequest, LoginRequest, RotationRequest, UpdateUserRequest, UserListView, UserView
from passguard.control.models import ScanListView, ScanReportView
from passguard.control.models import (
    CreateServiceSecretRequest, RevealedServiceSecretView, RevealServiceSecretRequest,
    ServiceSecretListView, ServiceSecretName, ServiceSecretView, UpdateServiceSecretRequest,
)
from passguard.control.planner import OllamaPlanner, ReplacementPlan
from passguard.control.repository import ControlError, ControlRepository, Identity
from passguard.control.panel import mount_panel
from passguard.control.security import COOKIE_NAME, COOKIE_PATH, SecuritySettings, valid_csrf
from passguard.scanner.client import ScannerClient
from passguard.scanner.errors import ScanError, failure
from passguard.scanner.upload import read_archive


def create_app(repository=None, vault=None, security: SecuritySettings | None = None, probe=None, scanner=None, panel_dir: Path | None = None) -> FastAPI:
    security = security or SecuritySettings.from_env()
    scan_lock = Lock()
    plan_lock = Lock()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owned_vault = None
        if repository is None:
            settings = Settings.from_env()
            owned_vault = VaultClient(settings.vault_addr, settings.ca_file, settings.identity_dir)
            app.state.vault = owned_vault
            app.state.repository = ControlRepository(settings, owned_vault)
        else:
            app.state.repository, app.state.vault = repository, vault
        app.state.scanner = scanner or ScannerClient()
        app.state.planner = OllamaPlanner.from_env()
        with httpx.Client(base_url=os.getenv("DEMO_URL", "http://demo:8001"), timeout=8, trust_env=False) as demo:
            def default_probe():
                try:
                    response = demo.get("/ready")
                    return response.status_code == 200 and response.json().get("status") == "ready"
                except (httpx.HTTPError, ValueError):
                    return False
            app.state.probe = probe or default_probe
            try:
                yield
            finally:
                if owned_vault:
                    owned_vault.close()
                if scanner is None:
                    app.state.scanner.close()
                if app.state.planner is not None:
                    app.state.planner.close()

    app = FastAPI(title="PassGuard — управляющий API", version="0.4.0", lifespan=lifespan)

    @app.middleware("http")
    async def browser_protection(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            referer = request.headers.get("referer")
            if origin is None and referer:
                parsed = urlsplit(referer)
                origin = f"{parsed.scheme}://{parsed.netloc}"
            if origin is not None and origin not in security.allowed_origins:
                return JSONResponse(status_code=403, content={"detail": "Источник запроса не разрешён", "code": "invalid_origin"})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.url.path.startswith(COOKIE_PATH):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ControlError)
    async def control_error(_: Request, error: ControlError):
        return JSONResponse(status_code=error.status, content={"detail": error.detail, "code": error.code})

    @app.exception_handler(ScanError)
    async def scan_error(_: Request, error: ScanError):
        return JSONResponse(status_code=error.status, content={"detail": error.detail, "code": error.code})

    @app.exception_handler(DatabaseUnavailable)
    @app.exception_handler(VaultError)
    async def dependency_error(_: Request, __: Exception):
        return JSONResponse(status_code=503, content={"detail": "Зависимость управляющего API недоступна", "code": "dependency_unavailable"})

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, error: RequestValidationError):
        # Pydantic's standard response includes input values. Password inputs
        # and arbitrary request bodies must not be echoed into API errors.
        errors = [{"loc": list(item["loc"]), "type": item["type"], "msg": item["msg"]} for item in error.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

    def current_identity(request: Request, token: Annotated[str | None, Cookie(alias=COOKIE_NAME)] = None):
        identity = request.app.state.repository.authenticate(token)
        if identity is None:
            raise ControlError(401, "authentication_required", "Требуется вход в систему")
        return identity

    def allow(*roles):
        def permission(request: Request, identity: Annotated[Identity, Depends(current_identity)],
                       csrf: Annotated[str | None, Header(alias="X-CSRF-Token")] = None):
            if identity.user["role"] not in roles:
                request.app.state.repository.audit(identity.user, "access.denied", "denied", {"route": request.scope["route"].path})
                raise ControlError(403, "permission_denied", "Недостаточно прав")
            if request.method not in ("GET", "HEAD", "OPTIONS") and not valid_csrf(csrf, identity.csrf_token):
                request.app.state.repository.audit(identity.user, "csrf.denied", "denied")
                raise ControlError(403, "csrf_failed", "CSRF-токен не принят")
            return identity
        return permission

    any_user = allow("admin", "operator", "auditor")
    admins = allow("admin")
    auditors = allow("admin", "auditor")
    operators = allow("admin", "operator")
    prefix = COOKIE_PATH

    def provider(request: Request):
        if request.app.state.vault is None:
            raise VaultUnavailable("Vault client is unavailable")
        return request.app.state.vault

    def clear_cookie(response: Response):
        response.delete_cookie(COOKIE_NAME, path=COOKIE_PATH, secure=security.cookie_secure, httponly=True, samesite="strict")

    @app.get("/health", summary="Состояние процесса")
    def health():
        return {"status": "ok", "service": "passguard-control"}

    @app.get("/ready", summary="Доступ к Vault и управляющей базе")
    def ready(request: Request):
        request.app.state.repository.ready()
        return {"status": "ready"}

    @app.post(prefix + "/auth/login", response_model=AuthView, summary="Войти")
    def login(body: LoginRequest, request: Request, response: Response):
        peer = (request.client.host if request.client else "unknown")[:64]
        result = request.app.state.repository.login(body.username, body.password.get_secret_value(), peer, security.session_seconds)
        response.set_cookie(COOKIE_NAME, result.token, max_age=security.session_seconds,
                            path=COOKIE_PATH, httponly=True, secure=security.cookie_secure, samesite="strict")
        return {"user": result.user, "csrf_token": result.csrf_token}

    @app.get(prefix + "/auth/me", response_model=AuthView, summary="Текущий пользователь и CSRF-токен")
    def me(identity: Annotated[Identity, Depends(any_user)]):
        return {"user": identity.user, "csrf_token": identity.csrf_token}

    @app.post(prefix + "/auth/logout", status_code=204, summary="Завершить сессию")
    def logout(request: Request, identity: Annotated[Identity, Depends(any_user)]):
        request.app.state.repository.logout(identity)
        response = Response(status_code=204)
        clear_cookie(response)
        return response

    @app.post(prefix + "/auth/password", status_code=204, summary="Сменить пароль и завершить все свои сессии")
    def password(body: ChangePasswordRequest, request: Request, identity: Annotated[Identity, Depends(any_user)]):
        request.app.state.repository.change_password(identity, body.current_password.get_secret_value(), body.new_password.get_secret_value())
        response = Response(status_code=204)
        clear_cookie(response)
        return response

    @app.get(prefix + "/users", response_model=UserListView, summary="Список пользователей")
    def users(request: Request, _: Annotated[Identity, Depends(admins)],
              limit: Annotated[int, Query(ge=1, le=100)] = 50, offset: Annotated[int, Query(ge=0, le=100000)] = 0):
        return {"items": request.app.state.repository.users(limit, offset)}

    @app.post(prefix + "/users", status_code=201, response_model=UserView, summary="Создать пользователя")
    def create_user(body: CreateUserRequest, request: Request, identity: Annotated[Identity, Depends(admins)]):
        return request.app.state.repository.create_user(identity, body.username, body.password.get_secret_value(), body.role.value)

    @app.patch(prefix + "/users/{user_id}", response_model=UserView, summary="Изменить роль или активность пользователя")
    def update_user(user_id: UUID, body: UpdateUserRequest, request: Request, identity: Annotated[Identity, Depends(admins)]):
        return request.app.state.repository.update_user(identity, user_id, body.role.value if body.role else None, body.active)

    @app.get(prefix + "/audit", summary="Журнал действий")
    def audit(request: Request, _: Annotated[Identity, Depends(auditors)],
              limit: Annotated[int, Query(ge=1, le=100)] = 50, before_id: Annotated[int | None, Query(ge=1)] = None):
        items = request.app.state.repository.audit_events(limit, before_id)
        return {"items": items, "next_before_id": items[-1]["id"] if len(items) == limit else None}

    @app.get(prefix + "/secrets", summary="Метаданные учебного секрета")
    def secrets(request: Request, _: Annotated[Identity, Depends(any_user)]):
        return {"items": [provider(request).database_role("demo-db")]}

    @app.get(prefix + "/secrets/kv", response_model=ServiceSecretListView, summary="Имена секретов сервисов")
    def service_secrets(request: Request, _: Annotated[Identity, Depends(any_user)]):
        try:
            return {"items": provider(request).service_secret_names()}
        except VaultDenied:
            raise ControlError(503, "service_secrets_unavailable", "Проверьте настройку хранилища секретов сервисов в Vault.") from None

    @app.get(prefix + "/secrets/kv/{name}", response_model=ServiceSecretView, summary="Сведения о секрете сервиса")
    def service_secret(name: ServiceSecretName, request: Request, _: Annotated[Identity, Depends(any_user)]):
        try:
            return provider(request).service_secret_metadata(name)
        except VaultSecretNotFound:
            raise ControlError(404, "service_secret_not_found", "Запись не найдена.") from None

    @app.post(prefix + "/secrets/kv/{name}/reveal", response_model=RevealedServiceSecretView,
              summary="Показать текущее значение секрета сервиса")
    def reveal_service_secret(name: ServiceSecretName, body: RevealServiceSecretRequest, request: Request,
                              identity: Annotated[Identity, Depends(admins)]):
        repo = request.app.state.repository
        repo.confirm_secret_access(identity, body.password.get_secret_value(), name)
        action = "secrets.kv.reveal"
        details = {"secret_id": name}
        try:
            version, value = provider(request).read_service_secret(name)
        except VaultSecretNotFound:
            repo.audit(identity.user, action, "failed", details)
            raise ControlError(404, "service_secret_not_found", "У записи нет доступного значения.") from None
        except VaultDenied:
            repo.audit(identity.user, action, "denied", details)
            raise ControlError(503, "service_secret_read_unavailable", "Для просмотра обновите политику Vault через scripts.setup_service_secrets.") from None
        except VaultError:
            repo.audit(identity.user, action, "failed", details)
            raise
        repo.audit(identity.user, action, "success", {**details, "version": version})
        return RevealedServiceSecretView(version=version, value=value)

    def save_service_secret(request: Request, identity: Identity, name: str, value: SecretStr, expected_version: int):
        repo = request.app.state.repository
        action = "secrets.kv.update" if expected_version else "secrets.kv.create"
        details = {"secret_id": name, "expected_version": expected_version}
        repo.audit(identity.user, action, "started", details)
        try:
            metadata = provider(request).write_service_secret(name, value, expected_version)
        except VaultVersionConflict:
            repo.audit(identity.user, action, "failed", details)
            if expected_version == 0:
                raise ControlError(409, "service_secret_exists", "Секрет с таким именем уже есть.") from None
            raise ControlError(409, "service_secret_conflict", "Версия записи изменилась. Откройте запись заново.") from None
        except VaultDenied:
            repo.audit(identity.user, action, "denied", details)
            raise ControlError(503, "service_secrets_unavailable", "Проверьте настройку хранилища секретов сервисов в Vault.") from None
        except VaultError:
            repo.audit(identity.user, action, "unknown", details)
            raise ControlError(503, "service_secret_write_unknown", "Запись не подтверждена. Проверьте текущую версию секрета.") from None
        repo.audit(identity.user, action, "success", {**details, "version": metadata["version"]})
        return metadata

    @app.post(prefix + "/secrets/kv", status_code=201, response_model=ServiceSecretView, summary="Добавить секрет сервиса")
    def create_service_secret(body: CreateServiceSecretRequest, request: Request, identity: Annotated[Identity, Depends(admins)]):
        return save_service_secret(request, identity, body.name, body.value, 0)

    @app.patch(prefix + "/secrets/kv/{name}", response_model=ServiceSecretView, summary="Обновить значение секрета сервиса")
    def update_service_secret(name: ServiceSecretName, body: UpdateServiceSecretRequest, request: Request,
                              identity: Annotated[Identity, Depends(admins)]):
        return save_service_secret(request, identity, name, body.value, body.expected_version)

    @app.post(prefix + "/checks/demo", summary="Проверить демонстрационное приложение")
    def check_demo(request: Request, identity: Annotated[Identity, Depends(operators)]):
        available = request.app.state.probe()
        request.app.state.repository.audit(identity.user, "checks.demo", "success" if available else "failed")
        return {"status": "ready" if available else "unavailable"}

    @app.post(prefix + "/secrets/demo-db/rotate", summary="Заменить пароль учебной БД")
    def rotate(body: RotationRequest, request: Request, identity: Annotated[Identity, Depends(admins)]):
        repo = request.app.state.repository
        operation, created = repo.begin_rotation(identity, body.idempotency_key, body.reason.value)
        if created:
            try:
                provider(request).rotate_database_password("demo-db")
            except VaultError as error:
                state = "failed" if isinstance(error, VaultDenied) else "unknown"
                operation = repo.finish_rotation(identity, body.idempotency_key, state)
            else:
                operation = repo.finish_rotation(identity, body.idempotency_key, "succeeded")
        status = 202 if operation["status"] == "in_progress" else (502 if operation["status"] in ("failed", "unknown") else 200)
        return JSONResponse(status_code=status, content=jsonable_encoder({"operation": operation, "replayed": not created}))

    @app.get(prefix + "/operations/{operation_id}", summary="Проверить результат операции")
    def operation(operation_id: UUID, request: Request, _: Annotated[Identity, Depends(auditors)]):
        return request.app.state.repository.operation(operation_id)

    @app.post(prefix + "/scans", status_code=201, response_model=ScanReportView, summary="Проверить ZIP с исходниками",
              openapi_extra={"requestBody": {"required": True, "content": {
                  "application/zip": {"schema": {"type": "string", "format": "binary"}}
              }}})
    async def create_scan(request: Request, identity: Annotated[Identity, Depends(operators)]):
        if not scan_lock.acquire(blocking=False):
            raise failure("scanner_busy")
        repo = request.app.state.repository
        try:
            archive = await read_archive(request)
            await run_in_threadpool(repo.audit, identity.user, "scans.create", "started")
            result = await run_in_threadpool(request.app.state.scanner.scan, archive)
            return await run_in_threadpool(repo.save_scan, identity, result)
        except ScanError as error:
            await run_in_threadpool(repo.audit, identity.user, "scans.create", "failed", {"code": error.code})
            raise
        finally:
            scan_lock.release()

    @app.get(prefix + "/scans", response_model=ScanListView, summary="Список отчётов сканирования")
    def scans(request: Request, _: Annotated[Identity, Depends(any_user)],
              limit: Annotated[int, Query(ge=1, le=100)] = 50, offset: Annotated[int, Query(ge=0, le=100000)] = 0):
        return {"items": request.app.state.repository.scans(limit, offset)}

    @app.get(prefix + "/scans/{scan_id}", response_model=ScanReportView, summary="Очищенный отчёт сканирования")
    def scan_report(scan_id: UUID, request: Request, _: Annotated[Identity, Depends(any_user)]):
        return request.app.state.repository.scan_report(scan_id)

    @app.post(prefix + "/scans/{scan_id}/plan", response_model=ReplacementPlan, summary="Подготовить план замены по находкам")
    def scan_plan(scan_id: UUID, request: Request, identity: Annotated[Identity, Depends(operators)]):
        repo = request.app.state.repository
        report = ScanReportView.model_validate(repo.scan_report(scan_id))
        if not report.result.findings:
            raise ControlError(409, "scan_without_findings", "В отчёте нет находок для составления плана.")
        planner = request.app.state.planner
        if planner is None:
            raise ControlError(503, "assistant_disabled", "Подключите Ollama по инструкции в README PassGuard.")
        if not plan_lock.acquire(blocking=False):
            raise ControlError(429, "assistant_busy", "Модель составляет другой план. Повторите запрос чуть позже.")

        details = {"scan_id": str(scan_id), "findings_count": len(report.result.findings)}
        try:
            repo.audit(identity.user, "scans.plan", "started", details)
            plan = planner.generate(report.result)
        except ControlError as error:
            repo.audit(identity.user, "scans.plan", "failed", {**details, "code": error.code})
            raise
        else:
            repo.audit(identity.user, "scans.plan", "success", details)
            return plan
        finally:
            plan_lock.release()

    mount_panel(app, panel_dir)
    return app


app = create_app()

from datetime import datetime, timezone
import json
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from passguard.control.app import create_app
from passguard.control.planner import OllamaPlanner
from passguard.control.repository import Identity
from passguard.control.security import COOKIE_NAME, COOKIE_PATH
from passguard.scanner.models import Finding, ScanResult


CSRF = {"X-CSRF-Token": "unit-plan-csrf"}
MARKER = "synthetic-marker-in-metadata"


def ollama_answer(kind="password", review="consumers"):
    return httpx.Response(200, json={
        "done": True,
        "done_reason": "stop",
        "message": {"content": json.dumps({"groups": [{"kind": kind, "review": review}]})},
    })


def make_client(monkeypatch, role="admin", *, findings=True, enabled=True):
    now = datetime.now(timezone.utc)
    actor = {"id": uuid4(), "username": "plan_tester", "role": role, "active": True, "created_at": now}
    identity = Identity(actor, "unit-plan-csrf", "unit-plan-digest")
    finding = Finding(id="F0001", file_id="file_0001", path=f"src/{MARKER}.py",
                      line=14, end_line=14, rule_id=MARKER, kind="password")
    result = ScanResult(files_scanned=1, bytes_scanned=100, findings=[finding] if findings else [], skipped_files=[])
    scan_id = uuid4()
    repo = Mock()
    repo.authenticate.side_effect = lambda token: identity if token == "unit-plan-session" else None
    repo.scan_report.return_value = {
        "id": scan_id, "actor_id": actor["id"], "created_at": now,
        "findings_count": len(result.findings), "result": result.model_dump(),
    }
    model = Mock(side_effect=lambda _: ollama_answer())
    http = httpx.Client(base_url="http://ollama:11434", transport=httpx.MockTransport(model))
    monkeypatch.setattr(OllamaPlanner, "from_env", lambda: OllamaPlanner(http, "qwen2.5:3b") if enabled else None)
    if not enabled:
        http.close()
    vault = Mock()
    client = TestClient(create_app(repo, vault, scanner=Mock()))
    if role is not None:
        client.cookies.set(COOKIE_NAME, "unit-plan-session", path=COOKIE_PATH)
    return client, f"{COOKIE_PATH}/scans/{scan_id}/plan", model, repo, vault


@pytest.mark.parametrize("role", ["admin", "operator"])
def test_plan_sends_only_aggregates_and_does_not_change_secrets(monkeypatch, role):
    client, url, model, repo, vault = make_client(monkeypatch, role)
    with client:
        response = client.post(url, headers=CSRF, json={"prompt": MARKER})
    assert response.status_code == 200
    group, = response.json()["groups"]
    assert group["kind"] == "password" and group["findings_count"] == 1
    assert "список приложений" in group["steps"][1]
    assert "смените найденный пароль" in group["steps"][2]
    assert "старые реквизиты отклоняются" in group["steps"][3]
    assert "повторите проверку" in group["steps"][4]
    model.assert_called_once()
    request = model.call_args.args[0]
    assert request.method == "POST" and request.url.path == "/api/chat"
    assert MARKER.encode() not in request.content
    assert "cookie" not in request.headers and "x-csrf-token" not in request.headers
    data = json.loads(request.content)
    assert "tools" not in data and data["stream"] is False
    assert json.loads(data["messages"][-1]["content"]) == {"matches_by_kind": {"password": 1}}
    assert repo.audit.call_args.args[1:3] == ("scans.plan", "success")
    assert set(repo.audit.call_args.args[-1]) == {"scan_id", "findings_count"}
    repo.save_scan.assert_not_called()
    vault.rotate_database_password.assert_not_called()


@pytest.mark.parametrize("role,headers,status", [
    (None, CSRF, 401), ("auditor", CSRF, 403), ("admin", {}, 403),
    ("admin", {**CSRF, "Origin": "http://untrusted.invalid"}, 403),
])
def test_plan_requires_authorized_session_and_csrf(monkeypatch, role, headers, status):
    client, url, model, repo, _ = make_client(monkeypatch, role)
    with client:
        assert client.post(url, headers=headers).status_code == status
    repo.scan_report.assert_not_called()
    model.assert_not_called()


@pytest.mark.parametrize("findings,enabled,status,code", [
    (False, True, 409, "scan_without_findings"), (True, False, 503, "assistant_disabled"),
])
def test_plan_skips_model_when_report_is_clean_or_model_disabled(monkeypatch, findings, enabled, status, code):
    client, url, model, _, _ = make_client(monkeypatch, findings=findings, enabled=enabled)
    with client:
        response = client.post(url, headers=CSRF)
    assert response.status_code == status and response.json()["code"] == code
    model.assert_not_called()


def test_invalid_plan_and_model_error_fail_cleanly_and_can_be_retried(monkeypatch):
    client, url, model, repo, _ = make_client(monkeypatch)
    model.side_effect = [ollama_answer("token"), ollama_answer(review=MARKER), httpx.Response(500, text=MARKER), ollama_answer()]
    with client:
        invalid = client.post(url, headers=CSRF)
        unknown_review = client.post(url, headers=CSRF)
        unavailable = client.post(url, headers=CSRF)
        success = client.post(url, headers=CSRF)
    assert invalid.status_code == 502 and invalid.json()["code"] == "assistant_invalid_plan"
    assert unknown_review.status_code == 502 and MARKER not in unknown_review.text
    assert unavailable.status_code == 503 and unavailable.json()["code"] == "assistant_unavailable"
    assert success.status_code == 200
    assert MARKER not in unavailable.text
    assert MARKER not in str(repo.audit.call_args_list)

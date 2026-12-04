from collections import Counter
import json
import os
from typing import Literal

import httpx
from pydantic import Field

from passguard.control.repository import ControlError
from passguard.scanner.models import FindingKind, SafeModel, ScanResult


SYSTEM_PROMPT = """Ты помощник по реагированию на возможное раскрытие секретов.
В JSON указано количество совпадений по типам, обнаруженным при проверке снимка исходников.
Верни по одной группе на каждый указанный тип в порядке разбора. Учитывай возможное влияние
каждого типа и число совпадений. Для поля review выбери одну уместную дополнительную проверку.
consumers — уточнить, какие приложения использовали секрет и какие из них надо переключить.
access_log — проверить, есть ли в журнале необычное использование секрета.
published_copies — выяснить, мог ли секрет попасть в ранее опубликованные копии кода.
Используй только типы из переданных данных. Совпадения означают возможное раскрытие."""

Review = Literal["consumers", "access_log", "published_copies"]
REVIEW_STEPS: dict[Review, str] = {
    "consumers": "Составьте список приложений, которые используют секрет и должны перейти на новое значение.",
    "access_log": "Проверьте журнал доступа сервиса на необычные обращения за период возможного раскрытия.",
    "published_copies": "Уточните, попадал ли секрет в ранее опубликованные версии, историю Git или сборки.",
}

ROTATION_STEPS: dict[FindingKind, str] = {
    "password": "При подтверждении смените найденный пароль в сервисе, которому он принадлежит, и настройте потребителей на новый пароль из хранилища.",
    "private_key": "При подтверждении выпустите новую пару ключей, переключите потребителей и отзовите доверие к прежнему открытому ключу или сертификату.",
    "token": "При подтверждении выпустите новый токен у поставщика, переключите потребителей на него и отзовите старый токен.",
    "credential": "При подтверждении замените найденные учётные данные у владельца сервиса и настройте потребителей на новые данные из хранилища.",
}
CONFIRM_STEP = "Проверьте указанное в отчёте место, определите назначение секрета и свяжитесь с его владельцем."
VERIFY_STEP = "Проверьте работу потребителей с новым секретом и убедитесь, что старые реквизиты отклоняются при новом подключении."
CLEANUP_STEP = "Удалите значение секрета из исходников и повторите проверку снимка кода."


class SuggestedGroup(SafeModel):
    kind: FindingKind
    review: Review


class SuggestedPlan(SafeModel):
    groups: list[SuggestedGroup] = Field(min_length=1, max_length=4)


class PlanGroup(SafeModel):
    kind: FindingKind
    findings_count: int
    steps: list[str]


class ReplacementPlan(SafeModel):
    groups: list[PlanGroup]


class OllamaPlanner:
    def __init__(self, http: httpx.Client, model: str):
        self.http = http
        self.model = model

    @classmethod
    def from_env(cls):
        endpoint = os.getenv("OLLAMA_URL", "").strip()
        if not endpoint:
            return None
        http = httpx.Client(base_url=endpoint, timeout=httpx.Timeout(120, connect=5), trust_env=False)
        return cls(http, os.getenv("OLLAMA_MODEL", "qwen2.5:3b"))

    def close(self):
        self.http.close()

    def generate(self, result: ScanResult) -> ReplacementPlan:
        # Finding.kind is a closed enumeration. No string from the archive or
        # report location is interpolated into the model request.
        counts = Counter(finding.kind for finding in result.findings)
        try:
            response = self.http.post("/api/chat", json={
                "model": self.model,
                "stream": False,
                "format": SuggestedPlan.model_json_schema(),
                "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 256},
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps({"matches_by_kind": counts}, sort_keys=True)},
                ],
            })
            response.raise_for_status()
        except httpx.HTTPError:
            raise ControlError(503, "assistant_unavailable", "Ollama недоступна или модель ещё не загружена.") from None

        try:
            data = response.json()
            if data["done"] is not True or data.get("done_reason") == "length":
                raise ValueError("Incomplete generation")
            plan = SuggestedPlan.model_validate_json(data["message"]["content"])
            if Counter(group.kind for group in plan.groups) != dict.fromkeys(counts, 1):
                raise ValueError("Plan groups do not match the report")
        except (ValueError, KeyError, TypeError):
            raise ControlError(502, "assistant_invalid_plan", "Модель вернула неполный или некорректный план. Повторите запрос.") from None

        return ReplacementPlan(groups=[
            PlanGroup(kind=group.kind, findings_count=counts[group.kind],
                      steps=[CONFIRM_STEP, REVIEW_STEPS[group.review], ROTATION_STEPS[group.kind], VERIFY_STEP, CLEANUP_STEP])
            for group in plan.groups
        ])

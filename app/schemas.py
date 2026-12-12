"""Pydantic-схемы сервиса аудита MikroTik ACL.

Содержит:
    * модели HTTP API (запрос/ответ аудита, health/ready);
    * строгие модели валидации JSON, который генерирует LLM
      (``LLMAuditResult``); невалидный ответ трактуется как сбой LLM-слоя,
      а не как сбой сервиса (fallback в статический режим);
    * общие константы: шкала риска и обязательный дисклеймер.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# --- шкала риска и общие константы -------------------------------------------------

RiskLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
FindingSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
AnalysisMode = Literal["hybrid_llm", "static_fallback"]

#: числовые веса уровней риска (для сравнения и «пола» риска)
RISK_RANK: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

#: максимальная длина конфигурации (защита от перегруза/долгого инференса)
MAX_CONFIG_CHARS: int = 20_000

#: обязательный дисклеймер в каждом ответе аудита
DISCLAIMER: str = (
    "This report is generated automatically by a deterministic rule set "
    "(app/rules.py) and, optionally, by a local LLM (Ollama). The LLM part "
    "is advisory only: false positives and missed issues are possible. Before "
    "applying changes to production equipment, verify every finding and "
    "remediation CLI command with a network engineer and test them in a lab "
    "environment. The service runs in Read-Only Advisory mode: it does not "
    "connect to the router and never modifies its configuration."
)


def highest_risk(*risks: RiskLevel) -> RiskLevel:
    """Вернуть максимальный из переданных уровней риска (без аргументов — LOW)."""
    best: RiskLevel = "LOW"
    for risk in risks:
        if RISK_RANK[risk] > RISK_RANK[best]:
            best = risk
    return best


# --- HTTP API ----------------------------------------------------------------------


class HealthResponse(BaseModel):
    """Ответ liveness-проверки."""

    status: Literal["ok"] = "ok"


class AuditRequest(BaseModel):
    """Тело запроса ``POST /audit``."""

    config_text: str = Field(
        ...,
        min_length=1,
        max_length=MAX_CONFIG_CHARS,
        description=(
            "Экспорт RouterOS (полный конфиг или секция /ip firewall filter), "
            "включая переносы строк через обратный слэш."
        ),
    )
    use_llm: bool = Field(
        default=True,
        description="Если false — выполняется только детерминированный слой.",
    )
    counters: dict[str, float] | None = Field(
        default=None,
        description=(
            "Необязательные счётчики трафика по индексам правил (ключ = индекс "
            "правила в отсортированном списке, значение = числовое значение). "
            "Используются для ML-проверки аномалий счётчиков."
        ),
    )

    @field_validator("config_text")
    @classmethod
    def _config_must_not_be_blank(cls, value: str) -> str:
        """Запрет пустых и чисто пробельных строк."""
        if not value.strip():
            raise ValueError("config_text не должен быть пустым или состоять из пробелов")
        return value


class Finding(BaseModel):
    """Один найденный в конфигурации дефект."""

    severity: FindingSeverity
    rule_snippet: str = Field(
        description="Фрагмент проблемного правила (или плейсхолдер, если правила нет)"
    )
    issue_title: str = Field(description="Краткий заголовок проблемы")
    description: str = Field(description="Почему это проблема, в терминах ИБ")
    remediation_cli: str = Field(
        description="CLI-команда(ы) RouterOS для устранения (advisory)"
    )


# --- строгая валидация JSON от LLM --------------------------------------------------


class LLMAuditFinding(BaseModel):
    """Finding в ответе LLM (строго валидируется)."""

    model_config = ConfigDict(extra="ignore")

    severity: FindingSeverity
    rule_snippet: str = Field(min_length=1)
    issue_title: str = Field(min_length=3)
    description: str = Field(min_length=5)
    remediation_cli: str = ""


class LLMAuditResult(BaseModel):
    """Полный ответ LLM на аудит (строго валидируется)."""

    model_config = ConfigDict(extra="ignore")

    overall_risk: RiskLevel
    findings: list[LLMAuditFinding] = Field(default_factory=list, max_length=25)
    summary: str = ""


class AuditResponse(BaseModel):
    """Ответ ``POST /audit``."""

    overall_risk: RiskLevel
    analysis_mode: AnalysisMode
    findings: list[Finding]
    summary: str
    disclaimer: str


class OllamaStatus(BaseModel):
    """Состояние Ollama на момент readiness-проверки."""

    available: bool
    base_url: str
    model: str
    detail: str | None = None


class DatabaseStatus(BaseModel):
    """Состояние PostgreSQL-хранилища на момент readiness-проверки."""

    available: bool
    url: str = "disabled"
    detail: str | None = None


class ReadinessResponse(BaseModel):
    """Ответ readiness-проверки."""

    ready: bool
    mode: Literal["llm_ready", "static_fallback"]
    ollama: OllamaStatus
    database: DatabaseStatus = Field(
        default_factory=lambda: DatabaseStatus(available=False, url="disabled")
    )


# --- хранилище правил (PostgreSQL) -------------------------------------------

DialectName = Literal["mikrotik", "iptables", "firewalld", "packet-filter"]


class ImportRequest(BaseModel):
    """Тело запроса ``POST /rules/import``."""

    config_text: str = Field(
        ...,
        min_length=1,
        max_length=MAX_CONFIG_CHARS,
        description=(
            "Текст конфигурации firewall: экспорт RouterOS (/ip firewall filter), "
            "pf-конфигурация OPNsense/FreeBSD (packet-filter), вывод iptables-save "
            "или XML rich-rules firewalld."
        ),
    )
    dialect: DialectName | None = Field(
        default=None,
        description="Диалект конфигурации; по умолчанию определяется автоматически.",
    )
    name: str | None = Field(default=None, max_length=255, description="Имя конфигурации")
    device: str | None = Field(
        default=None, max_length=255, description="Устройство-источник (hostname/IP роутера)"
    )
    source: str | None = Field(
        default=None, max_length=255, description="Откуда взята конфигурация (export, API, файл)"
    )


class RuleInfo(BaseModel):
    """Короткая карточка правила (для списков)."""

    id: uuid.UUID
    configuration_id: uuid.UUID
    position: int
    chain: str | None
    action: str | None
    raw: str
    node_count: int


class ConfigurationInfo(BaseModel):
    """Карточка импортированной конфигурации."""

    id: uuid.UUID
    dialect: str
    name: str | None
    device: str | None
    source: str | None
    sha256: str
    rule_count: int
    created_at: datetime


class ConfigurationDetail(ConfigurationInfo):
    """Конфигурация со списком её правил."""

    rules: list[RuleInfo] = Field(default_factory=list)


class RuleDetail(RuleInfo):
    """Полное правило: мета-поля + дерево AST (JSON)."""

    ast: dict


class ImportResponse(BaseModel):
    """Ответ ``POST /rules/import``."""

    configuration_id: uuid.UUID
    dialect: str
    rule_count: int
    rules: list[RuleInfo]

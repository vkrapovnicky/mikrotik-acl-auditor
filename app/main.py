"""FastAPI-приложение сервиса аудита MikroTik ACL.

Эндпоинты:
    * ``GET /health`` — liveness;
    * ``GET /ready``  — readiness + текущий режим (``llm_ready`` /
      ``static_fallback``);
    * ``POST /audit`` — гибридный аудит конфигурации.

Свернутое логирование, асинхронный httpx-клиент с таймаутами и обработка
необработанных исключений (500 вместо tracebacks в ответе).
"""

from __future__ import annotations

import logging
import os
import uuid
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from .auditor import AuditService
from .db import Database, sanitize_url
from .llm_client import OllamaClient
from .parsers import ParseError
from .schemas import (
    AuditRequest,
    AuditResponse,
    ConfigurationDetail,
    ConfigurationInfo,
    DatabaseStatus,
    HealthResponse,
    ImportRequest,
    ImportResponse,
    ReadinessResponse,
    RuleDetail,
    RuleInfo,
)
from .store import RuleStore

logger = logging.getLogger(__name__)

# корень проекта (parent от app/), чтобы load_dotenv не зависел от CWD
_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(ollama_client: OllamaClient | None = None, database: Database | None = None) -> FastAPI:
    """Фабрика приложения (позволяет inject-нуть mock Ollama / Database в тестах)."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Подхватываем .env из корня проекта; явно заданные переменные
        # окружения имеют приоритет (override=False).
        load_dotenv(_PROJECT_ROOT / ".env", override=False)
        logging.basicConfig(
            level=os.getenv("LOG_LEVEL", "INFO").upper(),
            format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        )
        client = ollama_client or OllamaClient.from_env()
        service = AuditService(client)
        app.state.ollama_client = client
        app.state.audit_service = service
        logger.info(
            "service started (base_url=%s model=%s)", client.base_url, client.model
        )

        # PostgreSQL-хранилище правил: best-effort — недоступная БД не
        # мешает /audit, но /rules/* отвечает 503.
        db = database if database is not None else Database.from_env()
        db_status = DatabaseStatus(available=False, url="disabled")
        if db is not None:
            db_status.url = sanitize_url(db.url)
            if await db.connect():
                db_status.available = True
            else:
                db_status.detail = db.detail
        store: RuleStore | None = RuleStore(db) if (db is not None and db.available) else None
        app.state.database = db
        app.state.database_status = db_status
        app.state.rule_store = store

        try:
            yield
        finally:
            if ollama_client is None:
                await client.close()
            if database is None and db is not None:
                await db.close()

    app = FastAPI(
        title="MikroTik ACL Auditor",
        description=(
            "Автоматизированный ИБ-аудит правил `/ip firewall filter` MikroTik "
            "RouterOS: детерминированные проверки + локальная LLM (Ollama) "
            "с защитой от Prompt Injection. Режим Read-Only Advisory."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    @app.get(
        "/health",
        response_model=HealthResponse,
        tags=["meta"],
        summary="Liveness-проверка",
    )
    async def health() -> HealthResponse:
        """Процесс жив. Не зависит от внешних сервисов."""
        return HealthResponse(status="ok")

    @app.get(
        "/ready",
        response_model=ReadinessResponse,
        tags=["meta"],
        summary="Readiness-проверка",
    )
    async def ready() -> ReadinessResponse:
        """Готовность статического движка, Ollama и PostgreSQL-хранилища."""
        service: AuditService = app.state.audit_service
        response = await service.readiness()
        response.database = app.state.database_status
        return response

    @app.post(
        "/audit",
        response_model=AuditResponse,
        tags=["audit"],
        summary="Аудит конфигурации /ip firewall filter",
    )
    async def audit(request: AuditRequest) -> AuditResponse:
        """Гибридный аудит (детерминированные проверки + LLM).

        При недоступности Ollama или ``use_llm=false`` возвращается
        полноценный отчёт детерминированного слоя
        (``analysis_mode="static_fallback"``) без HTTP-ошибки.
        """
        service: AuditService = app.state.audit_service
        return await service.audit(request)

    # --- хранилище правил (PostgreSQL) --------------------------------------

    def _store() -> RuleStore:
        store: RuleStore | None = app.state.rule_store
        if store is None:
            raise HTTPException(
                status_code=503,
                detail="PostgreSQL is not available (set DATABASE_URL)",
            )
        return store

    @app.post(
        "/rules/import",
        response_model=ImportResponse,
        tags=["rules"],
        summary="Импорт конфигурации: парсинг диалектом + AST в PostgreSQL",
    )
    async def import_rules(request: ImportRequest) -> ImportResponse:
        """Разобрать конфигуцию (mikrotik / packet-filter / iptables / firewalld,
        автоопределение) и сохранить каждое правило как AST-дерево в PostgreSQL."""
        try:
            return await _store().save_configuration(
                config_text=request.config_text,
                dialect=request.dialect,
                name=request.name,
                device=request.device,
                source=request.source,
            )
        except ParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get(
        "/rules",
        response_model=list[RuleInfo],
        tags=["rules"],
        summary="Список правил с фильтрами",
    )
    async def list_rules(
        configuration_id: uuid.UUID | None = Query(default=None),
        chain: str | None = Query(default=None, description="Точное совпадение chain"),
        action: str | None = Query(default=None, description="Точное совпадение action"),
        dialect: str | None = Query(
            default=None, description="mikrotik / packet-filter / iptables / firewalld"
        ),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> list[RuleInfo]:
        return await _store().list_rules(
            configuration_id=configuration_id,
            chain=chain,
            action=action,
            dialect=dialect,
            limit=limit,
        )

    @app.get(
        "/rules/configurations",
        response_model=list[ConfigurationInfo],
        tags=["rules"],
        summary="Список импортированных конфигураций",
    )
    async def list_configurations() -> list[ConfigurationInfo]:
        return await _store().list_configurations()

    @app.get(
        "/rules/configurations/{config_id}",
        response_model=ConfigurationDetail,
        tags=["rules"],
        summary="Конфигурация со списком её правил",
    )
    async def get_configuration(config_id: uuid.UUID) -> ConfigurationDetail:
        detail = await _store().get_configuration(config_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="configuration not found")
        return detail

    @app.get(
        "/rules/{rule_id}",
        response_model=RuleDetail,
        tags=["rules"],
        summary="Правило с полным деревом AST",
    )
    async def get_rule(rule_id: uuid.UUID) -> RuleDetail:
        detail = await _store().get_rule(rule_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="rule not found")
        return detail

    @app.delete(
        "/rules/configurations/{config_id}",
        status_code=204,
        tags=["rules"],
        summary="Удаление конфигурации вместе с правилами и AST-узлами",
    )
    async def delete_configuration(config_id: uuid.UUID) -> None:
        """Каскадное удаление: ``configurations -> rules -> ast_nodes``."""
        deleted = await _store().delete_configuration(config_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="configuration not found")


    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        """Необработанное исключение -> JSON 500 с логированием."""
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500, content={"detail": "Internal server error"}
        )

    return app


app = create_app()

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
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .auditor import AuditService
from .llm_client import OllamaClient
from .schemas import AuditRequest, AuditResponse, HealthResponse, ReadinessResponse

logger = logging.getLogger(__name__)

# корень проекта (parent от app/), чтобы load_dotenv не зависел от CWD
_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(ollama_client: OllamaClient | None = None) -> FastAPI:
    """Фабрика приложения (позволяет inject-нуть mock Ollama в тестах)."""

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
        try:
            yield
        finally:
            if ollama_client is None:
                await client.close()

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
        """Готовность статического движка и доступность Ollama."""
        service: AuditService = app.state.audit_service
        return await service.readiness()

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

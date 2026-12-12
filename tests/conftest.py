"""Общие fixtures: доступность PostgreSQL и клиент с реальным хранилищем.

Тесты хранилища помечены ``@pytest.mark.requires_db`` и пропускаются,
если PostgreSQL по ``TEST_DATABASE_URL``/``DATABASE_URL`` недоступен.
Остальные тесты (парсеры, AST, статический аудитор) БД не требуют.
"""

from __future__ import annotations

import asyncio
import os

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.db import Database


def db_url() -> str:
    """Строка подключения для тестов (явная или из окружения/.env)."""
    return os.getenv(
        "TEST_DATABASE_URL"
    ) or os.getenv(
        "DATABASE_URL", "postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/acl_auditor"
    )


def check_db() -> bool:
    """Одиночная проверка доступности БД (подключение + создание схемы)."""
    url = db_url()
    if not url:
        return False
    try:
        async def _probe() -> bool:
            database = Database(url, create_schema=True)
            try:
                return await database.connect()
            finally:
                await database.close()

        return asyncio.run(_probe())
    except Exception:  # noqa: BLE001 — любой сбой = БД недоступна
        return False


def pytest_collection_modifyitems(config, items) -> None:
    """Пропустить тесты requires_db, если PostgreSQL недоступен."""
    if not check_db():
        skip = pytest.mark.skip(reason="PostgreSQL недоступен (DATABASE_URL)")
        for item in items:
            if "requires_db" in item.keywords:
                item.add_marker(skip)


@pytest.fixture(scope="session")
def db_available() -> bool:
    return check_db()


def _mock_ollama():
    from app.llm_client import OllamaClient

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"models": [{"name": "mock"}]})
    )
    return OllamaClient(
        base_url="http://ollama.test",
        model="mock-model",
        http_client=httpx.AsyncClient(transport=transport),
    )


@pytest.fixture()
def db_client(db_available):
    """TestClient, подключённый к реальной БД (таблицы очищены перед тестом)."""
    if not db_available:
        pytest.skip("PostgreSQL недоступен (DATABASE_URL)")
    from app.main import create_app

    async def _truncate() -> None:
        database = Database(db_url(), create_schema=True)
        try:
            async with database.engine.begin() as conn:
                await conn.execute(
                    text("TRUNCATE ast_nodes, rules, configurations RESTART IDENTITY CASCADE")
                )
        finally:
            await database.close()

    asyncio.run(_truncate())
    app = create_app(ollama_client=_mock_ollama())
    with TestClient(app) as client:
        yield client


@pytest.fixture()
def no_db_client(monkeypatch):
    """TestClient с отключённым хранилищем (DATABASE_URL пуста)."""
    from app.main import create_app

    monkeypatch.setenv("DATABASE_URL", "")
    app = create_app(ollama_client=_mock_ollama())
    with TestClient(app) as client:
        yield client

"""Асинхронный слой подключения к PostgreSQL (SQLAlchemy 2.0 + asyncpg).

Настройки — переменные окружения:
    * ``DATABASE_URL`` — строка подключения SQLAlchemy-async,
      например ``postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/acl_auditor``.
      Пустое значение/отсутствие переменной — хранилище отключено
      (сервис продолжает работать: ``/audit`` не зависит от БД,
      endpoints ``/rules/*`` отвечают 503).

Схема (таблицы) создаётся автоматически при старте (``CREATE TABLE
IF NOT EXISTS`` через ``metadata.create_all``), повторный запуск
идемпотентен.
"""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import quote, unquote, urlparse, urlunparse

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from .models import Base

logger = logging.getLogger(__name__)

DEFAULT_DATABASE_URL = "postgresql+asyncpg://postgres:postgres@127.0.0.1:5432/acl_auditor"

#: таймаут установки подключения, сек (быстрый graceful-деград без
#: долгих ожиданий при упавшем PostgreSQL)
CONNECT_TIMEOUT_S = 5


def sanitize_url(url: str) -> str:
    """Скрыть пароль в строке подключения (для логирования и /ready)."""
    parsed = urlparse(url)
    if not parsed.netloc or "@" not in parsed.netloc:
        return url
    userinfo, _, hostport = parsed.netloc.rpartition("@")
    user, _, _password = userinfo.partition(":")
    return urlunparse(
        parsed._replace(netloc=f"{quote(unquote(user), safe='')}***@{hostport}")
    )


class Database:
    """Асинхронная обёртка над async-движком: engine + сессии + схема."""

    def __init__(self, url: str, *, echo: bool = False, create_schema: bool = True) -> None:
        self.url: str = url
        self.available: bool = False
        self.detail: str | None = None
        self._create_schema: bool = create_schema
        self.engine: AsyncEngine = create_async_engine(
            url,
            echo=echo,
            pool_pre_ping=True,
            pool_size=5,
            max_overflow=5,
            connect_args={"timeout": CONNECT_TIMEOUT_S},
        )
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            self.engine, expire_on_commit=False
        )

    @classmethod
    def from_env(cls) -> Database | None:
        """Создать из ``DATABASE_URL``; ``None``, если хранилище отключено."""
        url = os.getenv("DATABASE_URL", "").strip()
        if not url:
            return None
        return cls(url)

    async def connect(self) -> bool:
        """Проверить подключение и (опционально) создать схему.

        Best-effort: любой сбой логируется и возвращает ``False``,
        не прерывая запуск сервиса.
        """
        try:
            async with self.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            if self._create_schema:
                async with self.engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
            self.available = True
            self.detail = None
            logger.info("database connected: %s", sanitize_url(self.url))
            return True
        except Exception as exc:  # noqa: BLE001 — best-effort: любой сбой = БД недоступна
            self.available = False
            self.detail = str(exc)
            logger.warning("database unavailable at %s: %s", sanitize_url(self.url), exc)
            return False

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        return self._session_factory

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Сессия: commit при выходе без ошибки, откат при исключении."""
        async with self._session_factory() as session:
            yield session
            await session.commit()

    async def close(self) -> None:
        """Закрыть пул соединений (при остановке сервиса)."""
        await self.engine.dispose()

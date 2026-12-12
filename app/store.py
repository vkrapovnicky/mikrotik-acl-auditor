"""Слой персистентности: запись и чтение распарсенных правил в PostgreSQL.

:func:`RuleStore.save_configuration` выполняет весь цикл в одной
транзакции: парсинг диалектом -> строка ``configurations`` ->
строки ``rules`` (с полным деревом AST в JSONB) -> разложение дерева
в ``ast_nodes``. Отказ БД не влияет на ``/audit`` — сервис деградирует
грациозно (endpoints ``/rules/*`` отвечают 503).
"""

from __future__ import annotations

import hashlib
import logging
import uuid

from sqlalchemy import func, select

from .ast import RuleAST
from .db import Database
from .models import ASTNodeRow, Configuration, Rule
from .parsers import ParseError, parse_configuration
from .schemas import (
    ConfigurationDetail,
    ConfigurationInfo,
    ImportResponse,
    RuleDetail,
    RuleInfo,
)

logger = logging.getLogger(__name__)


def _count_nodes(ast: dict) -> int:
    """Число узлов в сериализованном дереве (JSONB-колонка ``rules.ast``)."""
    total = 1
    for child in ast.get("children", []):
        total += _count_nodes(child)
    return total


def _to_info(row: Configuration) -> ConfigurationInfo:
    return ConfigurationInfo(
        id=row.id,
        dialect=row.dialect,
        name=row.name,
        device=row.device,
        source=row.source,
        sha256=row.sha256,
        rule_count=row.rule_count,
        created_at=row.created_at,
    )


def _to_rule_info(row: Rule) -> RuleInfo:
    return RuleInfo(
        id=row.id,
        configuration_id=row.configuration_id,
        position=row.position,
        chain=row.chain,
        action=row.action,
        raw=row.raw,
        node_count=_count_nodes(row.ast),
    )


class RuleStore:
    """CRUD по конфигурациям и правилам с AST."""

    def __init__(self, db: Database) -> None:
        self.db = db

    # --- запись -------------------------------------------------------------

    async def save_configuration(
        self,
        *,
        config_text: str,
        dialect: str | None = None,
        name: str | None = None,
        device: str | None = None,
        source: str | None = None,
    ) -> ImportResponse:
        """Разобрать конфигуцию диалектом и сохранить с AST в БД."""
        result = parse_configuration(config_text, dialect)
        if not result.rules:
            # Конфигурация без правил в хранилище не имеет смысла:
            # либо текст не принадлежит выбранному диалекту, либо в нём
            # действительно нет правил (пустой импорт не поддерживается).
            hint = (
                ""
                if dialect is None
                else " (возможно, указан неверный диалект — повторите без поля 'dialect')"
            )
            raise ParseError(
                f"диалект {result.dialect}: в тексте не найдено ни одного правила{hint}"
            )
        sha256 = hashlib.sha256(config_text.encode("utf-8")).hexdigest()

        async with self.db.session() as session:
            cfg = Configuration(
                dialect=result.dialect,
                name=name,
                device=device,
                source=source,
                sha256=sha256,
                raw_text=config_text,
                meta=result.meta,
                rule_count=len(result.rules),
            )
            session.add(cfg)
            await session.flush()

            rule_rows: list[Rule] = []
            for rule_ast in result.rules:
                rule_row = Rule(
                    configuration_id=cfg.id,
                    position=rule_ast.position,
                    chain=rule_ast.chain,
                    action=rule_ast.action,
                    raw=rule_ast.raw,
                    ast=rule_ast.root.to_dict(),
                )
                session.add(rule_row)
                await session.flush()  # rule_row.id для ast_nodes
                await self._insert_ast_nodes(session, rule_row.id, rule_ast)
                rule_rows.append(rule_row)

            return ImportResponse(
                configuration_id=cfg.id,
                dialect=result.dialect,
                rule_count=len(rule_rows),
                rules=[_to_rule_info(row) for row in rule_rows],
            )

    async def _insert_ast_nodes(
        self, session, rule_id: uuid.UUID, rule_ast: RuleAST
    ) -> None:
        """Разложить дерево правила в ``ast_nodes`` (пре-порядок обхода)."""
        path_to_id: dict[str | None, uuid.UUID] = {}
        for row in rule_ast.flatten():
            node_row = ASTNodeRow(
                rule_id=rule_id,
                parent_id=path_to_id.get(row.parent_path),
                node_type=row.node.type.value,
                name=row.node.name,
                value=row.node.value,
                negated=row.node.negated,
                depth=row.depth,
                seq=row.seq,
                path=row.path,
            )
            session.add(node_row)
            await session.flush()  # id родителя для следующих детей
            path_to_id[row.path] = node_row.id

    # --- чтение -------------------------------------------------------------

    async def list_configurations(self) -> list[ConfigurationInfo]:
        async with self.db.session() as session:
            rows = (
                await session.execute(
                    select(Configuration).order_by(Configuration.created_at.desc())
                )
            ).scalars()
            return [_to_info(row) for row in rows]

    async def get_configuration(self, config_id: uuid.UUID) -> ConfigurationDetail | None:
        async with self.db.session() as session:
            row = await session.get(Configuration, config_id)
            if row is None:
                return None
            base = _to_info(row)
            return ConfigurationDetail(
                **base.model_dump(),
                rules=[_to_rule_info(r) for r in row.rules],
            )

    async def list_rules(
        self,
        *,
        configuration_id: uuid.UUID | None = None,
        chain: str | None = None,
        action: str | None = None,
        dialect: str | None = None,
        limit: int = 200,
    ) -> list[RuleInfo]:
        async with self.db.session() as session:
            stmt = select(Rule).order_by(Rule.configuration_id, Rule.position)
            if configuration_id is not None:
                stmt = stmt.where(Rule.configuration_id == configuration_id)
            if chain is not None:
                stmt = stmt.where(Rule.chain == chain)
            if action is not None:
                stmt = stmt.where(Rule.action == action)
            if dialect is not None:
                stmt = stmt.join(
                    Configuration, Rule.configuration_id == Configuration.id
                ).where(Configuration.dialect == dialect)
            stmt = stmt.limit(limit)
            rows = (await session.execute(stmt)).scalars()
            return [_to_rule_info(row) for row in rows]

    async def get_rule(self, rule_id: uuid.UUID) -> RuleDetail | None:
        async with self.db.session() as session:
            row = await session.get(Rule, rule_id)
            if row is None:
                return None
            return RuleDetail(
                id=row.id,
                configuration_id=row.configuration_id,
                position=row.position,
                chain=row.chain,
                action=row.action,
                raw=row.raw,
                node_count=_count_nodes(row.ast),
                ast=row.ast,
            )

    # --- удаление -----------------------------------------------------------

    async def delete_configuration(self, config_id: uuid.UUID) -> bool:
        """Удалить конфигурацию вместе с правилами и AST-узлами.

        :returns: ``False``, если конфигурация с таким id не найдена.
        """
        async with self.db.session() as session:
            row = await session.get(Configuration, config_id)
            if row is None:
                return False
            # каскад через relationships (delete-orphan) и FK ondelete:
            # configurations -> rules -> ast_nodes
            await session.delete(row)
            logger.info("configuration %s deleted", config_id)
            return True

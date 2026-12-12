"""ORM-модели PostgreSQL-хранилища распарсенных firewall-правил.

Три таблицы:

    configurations — импортированные конфигурации (исходный текст,
        диалект, sha256, служебная meta-информация документа);
    rules          — правила конфигурации: плоские мета-поля для
        быстрой фильтрации (chain, action, position) + полное дерево
        AST в JSONB-колонке ``ast``;
    ast_nodes      — разложение дерева AST по узлам (adjacency list:
        parent_id + path) для структурных SQL-запросов по поддереву
        правила без разбора JSON.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Базовый класс ORM-моделей хранилища правил."""


class Configuration(Base):
    """Импортированная конфигурация одного диалекта (целый документ)."""

    __tablename__ = "configurations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    dialect: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str | None] = mapped_column(String(255))
    device: Mapped[str | None] = mapped_column(String(255))
    source: Mapped[str | None] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    raw_text: Mapped[str] = mapped_column(Text)
    #: служебная мета-информация документа (политики цепочек iptables,
    #: имя таблицы, зона firewalld, ...)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict)
    rule_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    rules: Mapped[list[Rule]] = relationship(
        back_populates="configuration",
        cascade="all, delete-orphan",
        order_by="Rule.position",
        lazy="selectin",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Configuration id={self.id} dialect={self.dialect!r} rules={self.rule_count}>"


class Rule(Base):
    """Одно firewall-правило: мета-поля + полное дерево AST (JSONB)."""

    __tablename__ = "rules"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    configuration_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("configurations.id", ondelete="CASCADE"), index=True
    )
    #: порядковый номер правила в исходном документе (0-based)
    position: Mapped[int] = mapped_column(Integer)
    chain: Mapped[str | None] = mapped_column(String(64), index=True)
    action: Mapped[str | None] = mapped_column(String(32), index=True)
    #: исходная строка(ы) правила в синтаксисе диалекта
    raw: Mapped[str] = mapped_column(Text)
    #: полное дерево AST (RuleAST.root.to_dict())
    ast: Mapped[dict] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    configuration: Mapped[Configuration] = relationship(back_populates="rules")
    nodes: Mapped[list[ASTNodeRow]] = relationship(
        back_populates="rule",
        cascade="all, delete-orphan",
        order_by="ASTNodeRow.depth, ASTNodeRow.seq",
        lazy="selectin",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Rule id={self.id} position={self.position} chain={self.chain!r} action={self.action!r}>"


class ASTNodeRow(Base):
    """Один узел дерева AST правила (adjacency list для SQL-запросов)."""

    __tablename__ = "ast_nodes"
    __table_args__ = (UniqueConstraint("rule_id", "path", name="uq_ast_nodes_rule_path"),)

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    rule_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("rules.id", ondelete="CASCADE"), index=True
    )
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ast_nodes.id", ondelete="CASCADE"), index=True
    )
    node_type: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str | None] = mapped_column(String(128))
    value: Mapped[str | None] = mapped_column(Text)
    negated: Mapped[bool] = mapped_column(Boolean, default=False)
    depth: Mapped[int] = mapped_column(Integer)
    seq: Mapped[int] = mapped_column(Integer)
    #: позиционный путь от корня: "0", "0.1", "0.1.2"
    path: Mapped[str] = mapped_column(String(512), index=True)

    rule: Mapped[Rule] = relationship(back_populates="nodes")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<ASTNodeRow path={self.path!r} type={self.node_type!r} value={self.value!r}>"

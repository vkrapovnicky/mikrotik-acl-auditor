"""Диалектно-независимое AST firewall-правил.

Каждое правило любого поддерживаемого диалекта (MikroTik RouterOS,
iptables-save, firewalld rich-rules) разбивается парсером на единое
дерево узлов :class:`ASTNode`. Дерево описывает правило структурно:
куда/откуда трафик, протоколы, порты, состояния, действие — но без
привязки к синтаксису исходного диалекта.

Структура дерева (обобщённая):

    rule
    ├── chain        (name="chain", value="input")
    ├── match        — конъюнкция условий, сужающих матч
    │   ├── protocol (value="tcp")
    │   ├── source
    │   │   ├── address        (value="192.168.100.10")
    │   │   ├── address-list   (value="MGMT_SOURCES")
    │   │   └── interface-list (value="MGMT")
    │   ├── destination
    │   │   └── port-range     (value="22")
    │   └── state              (value="established,related")
    ├── action       (name="action", value="accept")
    ├── modifiers              (log, log-prefix, limit, ...)
    └── comment                (value="...")

Дети ``rule`` всегда в одном каноническом порядке:
``chain → match → action → modifiers → comment`` (отсутствующие —
пропускаются); порядок условий внутри ``match`` семантически неважен
(конъюнкция). Все парсеры (RouterOS, iptables, firewalld, pf) строят
одинаковую структуру для одного и того же логического правила.

Канонические имена узлов (``ASTNode.name``) — единые для всех
диалектов: ``src-address`` (RouterOS ``src-address``, iptables ``-s``,
pf ``from``, firewalld ``<source>``), ``dst-address`` (iptables ``-d``,
pf ``to``, firewalld ``<destination>``), ``dst-port`` (iptables
``--dport``, firewalld ``<port>``), ``protocol`` (pf ``proto``),
``in-interface``/``out-interface``, ``connection-state``,
``icmp-options``. Значения нормализуются, где разумно: iptables
``ACCEPT`` → ``accept``, ``INPUT`` → ``input``, ``ESTABLISHED`` →
``established``. Диалектно-специфичные параметры без единого
эквивалента сохраняются в узлах ``other`` под нормализованным именем
(iptables ``--limit`` → ``limit``) — без потери данных.

Дерево хранится в PostgreSQL дважды:
    * целиком — JSONB-колонка ``rules.ast`` (для API и переносимости);
    * разложенное по узлам — таблица ``ast_nodes`` (для структурных
      SQL-запросов: «все правила с dst-port 22», «все drop-правила в
      forward» и т.п., без разбора JSON).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class NodeType(StrEnum):
    """Типы узлов AST (единая онтология для всех диалектов)."""

    RULE = "rule"
    CHAIN = "chain"
    ACTION = "action"
    MATCH = "match"
    SOURCE = "source"
    DESTINATION = "destination"
    PROTOCOL = "protocol"
    ADDRESS = "address"
    ADDRESS_LIST = "address-list"
    PORT_RANGE = "port-range"
    INTERFACE = "interface"
    INTERFACE_LIST = "interface-list"
    STATE = "state"
    SERVICE = "service"
    ICMP = "icmp"
    MODIFIERS = "modifiers"
    MODIFIER = "modifier"
    COMMENT = "comment"
    OTHER = "other"


class ASTNode(BaseModel):
    """Один узел дерева AST firewall-правила.

    Лист — узел с ``value`` и без ``children``; внутренняя группа
    (например, ``source``) — с ``children``. Узел, совпадающий с
    отрицанием (``!`` в iptables, ``!``-префикс значения в RouterOS),
    помечается флагом ``negated``.
    """

    model_config = ConfigDict(frozen=True)

    type: NodeType
    name: str | None = Field(
        default=None,
        description=(
            "Каноническое имя параметра — единое для всех диалектов "
            "(src-address, dst-port, protocol, connection-state, ...); "
            "для диалектно-специфичных параметров — нормализованное имя "
            "(iptables --limit -> limit)"
        ),
    )
    value: str | None = Field(default=None, description="Текстовое значение-«лист»")
    negated: bool = Field(default=False, description="Условие отрицается (``!``)")
    children: list[ASTNode] = Field(default_factory=list)

    @property
    def is_leaf(self) -> bool:
        """Является ли узел листом (нет дочерних узлов)."""
        return not self.children

    def add(self, *nodes: ASTNode) -> ASTNode:
        """Добавить дочерних узлов и вернуть себя (fluent-стиль для парсеров)."""
        self.children.extend(nodes)
        return self

    def to_dict(self) -> dict[str, Any]:
        """Компактный dict для JSONB/API: пустые поля не сериализуются."""
        result: dict[str, Any] = {"type": self.type.value}
        if self.name is not None:
            result["name"] = self.name
        if self.value is not None:
            result["value"] = self.value
        if self.negated:
            result["negated"] = True
        if self.children:
            result["children"] = [child.to_dict() for child in self.children]
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ASTNode:
        """Восстановить узел из dict, полученного от :meth:`to_dict`."""
        return cls(
            type=NodeType(data["type"]),
            name=data.get("name"),
            value=data.get("value"),
            negated=bool(data.get("negated", False)),
            children=[cls.from_dict(child) for child in data.get("children", [])],
        )

    def iter_nodes(self) -> Iterator[ASTNode]:
        """Пройти все узлы дерева обходом в глубину (пре-порядок)."""
        yield self
        for child in self.children:
            yield from child.iter_nodes()

    def find(self, node_type: NodeType) -> list[ASTNode]:
        """Все узлы заданного типа в поддереве (включая себя)."""
        return [node for node in self.iter_nodes() if node.type == node_type]


@dataclass(frozen=True)
class ASTNodeRowData:
    """Один узел дерева, разложенный для записи в таблицу ``ast_nodes``.

    ``path`` — позиционный путь от корня (``0``, ``0.1``, ``0.1.2``);
    родитель однозначно определяется как ``parent_path``.
    """

    node: ASTNode
    depth: int
    seq: int
    path: str
    parent_path: str | None


class RuleAST(BaseModel):
    """Полное AST одного firewall-правила: мета-поля + корневое дерево.

    ``position`` — порядковый номер правила в исходном документе
    (0-based), одинаковый смысл во всех диалектах.
    """

    model_config = ConfigDict(frozen=True)

    dialect: str
    position: int
    chain: str | None = None
    action: str | None = None
    raw: str = ""
    root: ASTNode

    def to_dict(self) -> dict[str, Any]:
        """Полное сериализованное представление правила (для API/JSONB)."""
        return {
            "dialect": self.dialect,
            "position": self.position,
            "chain": self.chain,
            "action": self.action,
            "raw": self.raw,
            "ast": self.root.to_dict(),
        }

    def flatten(self) -> list[ASTNodeRowData]:
        """Разложить дерево в строки для таблицы ``ast_nodes``.

        Возвращает узлы в пре-порядке обхода: родитель всегда идёт до
        своих детей, что позволяет связывать их parent_id по порядку.
        """
        rows: list[ASTNodeRowData] = []

        def walk(node: ASTNode, depth: int, path: str, parent_path: str | None, seq: int) -> None:
            rows.append(ASTNodeRowData(node=node, depth=depth, seq=seq, path=path, parent_path=parent_path))
            for index, child in enumerate(node.children):
                walk(child, depth + 1, f"{path}.{index}", path, index)

        walk(self.root, 0, "0", None, 0)
        return rows

    def node_count(self) -> int:
        """Число узлов в дереве (включая корень)."""
        return sum(1 for _ in self.root.iter_nodes())


@dataclass
class ParseResult:
    """Результат разбора целой конфигурации диалектом.

    ``meta`` — служебная информация документа, не принадлежащая
    отдельным правилам: политики цепочек (iptables), имя таблицы,
    имя зоны firewalld и т.п.
    """

    dialect: str
    rules: list[RuleAST]
    meta: dict[str, Any] = field(default_factory=dict)

"""Парсер диалекта MikroTik RouterOS: экспорт секции ``/ip firewall filter``.

Переводит распарсенные правила (обработчик — :func:`app.rules.parse_filter_rules`)
в диалектно-независимое AST :class:`~app.ast.RuleAST`.

Соответствие параметров RouterOS узлам AST:

    chain               -> rule/chain
    action              -> rule/action
    protocol            -> match/protocol
    src-address         -> match/source/address
    src-address-list    -> match/source/address-list
    dst-address         -> match/destination/address
    dst-address-list    -> match/destination/address-list
    src-port            -> match/source/port-range
    dst-port            -> match/destination/port-range
    in-interface        -> match/source/interface
    in-interface-list   -> match/source/interface-list
    out-interface       -> match/destination/interface
    out-interface-list  -> match/destination/interface-list
    connection-state    -> match/state
    icmp-options        -> match/icmp
    log/log-prefix/...  -> rule/modifiers/modifier
    comment             -> rule/comment
    прочие параметры    -> match/other
"""

from __future__ import annotations

from ..ast import ASTNode, NodeType, ParseResult, RuleAST
from ..rules import FilterRule, NON_MATCHER_PARAMS, parse_filter_rules

DIALECT = "mikrotik"

#: параметры, уехавшие из «match» в modifiers
MODIFIER_PARAMS: frozenset[str] = frozenset({"log", "log-prefix", "disabled", "tarpit-status"})

#: параметры match -> (группа source|destination, тип узла)
_ADDRESS_PARAMS: dict[str, tuple[str, NodeType]] = {
    "src-address": ("source", NodeType.ADDRESS),
    "src-address-list": ("source", NodeType.ADDRESS_LIST),
    "dst-address": ("destination", NodeType.ADDRESS),
    "dst-address-list": ("destination", NodeType.ADDRESS_LIST),
    "src-port": ("source", NodeType.PORT_RANGE),
    "dst-port": ("destination", NodeType.PORT_RANGE),
    "in-interface": ("source", NodeType.INTERFACE),
    "in-interface-list": ("source", NodeType.INTERFACE_LIST),
    "out-interface": ("destination", NodeType.INTERFACE),
    "out-interface-list": ("destination", NodeType.INTERFACE_LIST),
}


def _mark(value: str) -> tuple[str, bool]:
    """Выделить ``!``-префикс значения RouterOS (отрицание, напр. ``!10.0.0.0/8``)."""
    if value.startswith("!"):
        return value[1:], True
    return value, False


def build_rule_ast(rule: FilterRule, position: int, dialect: str = DIALECT) -> RuleAST:
    """Построить AST из одного распарсенного правила RouterOS.

    :param dialect: метка ``RuleAST.dialect`` (по умолчанию ``"mikrotik"``).
    """
    root = ASTNode(type=NodeType.RULE)
    root.add(ASTNode(type=NodeType.CHAIN, name="chain", value=rule.chain))

    match = ASTNode(type=NodeType.MATCH)
    groups: dict[str, ASTNode] = {
        "source": ASTNode(type=NodeType.SOURCE),
        "destination": ASTNode(type=NodeType.DESTINATION),
    }
    modifiers = ASTNode(type=NodeType.MODIFIERS)
    comment: str | None = None

    for key, value in rule.params.items():
        if key in ("chain", "action"):
            continue
        if key == "comment":
            comment = value
            continue
        if key in MODIFIER_PARAMS:
            modifiers.add(ASTNode(type=NodeType.MODIFIER, name=key, value=value))
            continue
        if key in NON_MATCHER_PARAMS:
            continue  # action/chain/comment уже учтены; остальное не сужает матч
        value, negated = _mark(value)
        if key == "protocol":
            match.add(ASTNode(type=NodeType.PROTOCOL, name=key, value=value, negated=negated))
        elif key == "connection-state":
            match.add(ASTNode(type=NodeType.STATE, name=key, value=value, negated=negated))
        elif key == "icmp-options":
            match.add(ASTNode(type=NodeType.ICMP, name=key, value=value, negated=negated))
        elif key in _ADDRESS_PARAMS:
            group, node_type = _ADDRESS_PARAMS[key]
            groups[group].add(
                ASTNode(type=node_type, name=key, value=value, negated=negated)
            )
        else:
            match.add(ASTNode(type=NodeType.OTHER, name=key, value=value, negated=negated))

    if match.children or groups["source"].children or groups["destination"].children:
        if groups["source"].children:
            match.add(groups["source"])
        if groups["destination"].children:
            match.add(groups["destination"])
        root.add(match)
    # канонический порядок детей rule: chain → match → action → modifiers → comment
    if rule.action is not None:
        root.add(ASTNode(type=NodeType.ACTION, name="action", value=rule.action))
    if modifiers.children:
        root.add(modifiers)
    if comment is not None:
        root.add(ASTNode(type=NodeType.COMMENT, name="comment", value=comment))

    return RuleAST(
        dialect=dialect,
        position=position,
        chain=rule.chain,
        action=rule.action,
        raw=rule.raw,
        root=root,
    )


def parse(config_text: str) -> ParseResult:
    """Разобрать экспорт RouterOS и вернуть список AST-правил."""
    filter_rules = parse_filter_rules(config_text)
    return ParseResult(
        dialect=DIALECT,
        rules=[build_rule_ast(rule, index) for index, rule in enumerate(filter_rules)],
        meta={"section": "/ip firewall filter"},
    )

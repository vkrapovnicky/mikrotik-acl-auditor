"""Реестр диалектов firewall-DSL и автоопределение диалекта.

Каждый диалект — модуль с функцией ``parse(text) -> ParseResult``:
    * :mod:`app.parsers.mikrotik`      — экспорт RouterOS ``/ip firewall filter``;
    * :mod:`app.parsers.packet_filter` — pf-конфигурация FreeBSD/OPNsense
      (``pass``/``block`` + ``on``/``proto``/``from``/``to``; это НЕ часть
      RouterOS, у которой firewall живёт в ``/ip firewall``);
    * :mod:`app.parsers.iptables`      — вывод ``iptables-save``;
    * :mod:`app.parsers.firewalld`     — rich-rules firewalld (XML).

Автоопределение (:func:`detect_dialect`) — эвристика по характерным
маркерам синтаксиса; явное указание диалекта в запросе имеет
приоритет. Неизвестный/непарсируемый текст — :class:`ParseError`.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable

from . import firewalld, iptables, mikrotik, packet_filter
from ..ast import ParseResult

logger = logging.getLogger(__name__)

DIALECT_NAMES: tuple[str, ...] = (
    mikrotik.DIALECT,
    iptables.DIALECT,
    firewalld.DIALECT,
    packet_filter.DIALECT,
)

#: имя диалекта -> функция парсинга
PARSERS: dict[str, Callable[[str], ParseResult]] = {
    mikrotik.DIALECT: mikrotik.parse,
    iptables.DIALECT: iptables.parse,
    firewalld.DIALECT: firewalld.parse,
    packet_filter.DIALECT: packet_filter.parse,
}

#: диалект по умолчанию при неопределённом автоопределении
DEFAULT_DIALECT: str = mikrotik.DIALECT

_IPTABLES_TABLE_RE = re.compile(r"^\*(filter|nat|mangle|raw|security)\s*$", re.M)
_IPTABLES_RULE_RE = re.compile(r"^\s*-[AI]\s", re.M)
# pf (OPNsense/FreeBSD): маркеры set-директив и правил pass/block. Проверяем
# до MikroTik — они специфичны и не пересекаются ни с iptables, ни с RouterOS.
_PACKET_FILTER_RE = re.compile(
    r"^\s*(set\s+(skip|optimization|state-policy|timeout|debug|pool|fibs|max-src\w+|log)\b"
    r"|(pass|block)\s+(in|out|quick|log|on|proto|inet|inet6|return)\b)",
    re.M,
)
_MIKROTIK_RE = re.compile(r"(^|/)\s*ip\s+firewall|chain=|action=|in-interface|dst-port", re.M)
_XML_RE = re.compile(r"<(firewall|rich|rule|zone)\b")


class ParseError(ValueError):
    """Текст не распознан как конфигурация известного диалекта."""


def detect_dialect(text: str) -> str:
    """Эвристика диалекта по характерным маркерам синтаксиса.

    Порядок важности: XML firewalld (непересекается с остальным),
    затем iptables (``*filter`` / строки ``-A``), затем pf / OPNsense
    (``set skip``/``set optimization`` и правила ``pass``/``block`` — раньше
    MikroTik), затем MikroTik — он же диалект по умолчанию.
    """
    if _XML_RE.search(text):
        return firewalld.DIALECT
    if _IPTABLES_TABLE_RE.search(text) or _IPTABLES_RULE_RE.search(text):
        return iptables.DIALECT
    if _PACKET_FILTER_RE.search(text):
        return packet_filter.DIALECT
    if _MIKROTIK_RE.search(text):
        return mikrotik.DIALECT
    return DEFAULT_DIALECT


def parse_configuration(config_text: str, dialect: str | None = None) -> ParseResult:
    """Разобрать конфигуцию диалектом (явным или автоопределённым).

    :raises ParseError: неизвестное имя диалекта или ошибка парсинга.
    """
    chosen = (dialect or detect_dialect(config_text)).strip().lower()
    parser = PARSERS.get(chosen)
    if parser is None:
        raise ParseError(
            f"неизвестный диалект {dialect!r}; поддерживаются: {', '.join(PARSERS)}"
        )
    try:
        result = parser(config_text)
    except ValueError as exc:
        raise ParseError(f"диалект {chosen}: {exc}") from exc
    logger.info(
        "parsed %s configuration: dialect=%s rules=%d",
        "explicit",
        chosen,
        len(result.rules),
    )
    return result

"""Machine-learning anomaly checks built on Isolation Forest.

The deterministic layer (:mod:`app.rules`) finds explicit, rule-based defects.
This module adds a statistical layer: it treats each firewall rule as a point
in a numerical feature space and uses :class:`~app.isoforest.IsolationForest`
to flag rules that are structurally unlike the rest of the policy.

Implemented checks:
    * ``check_outdated_rules``     — rules whose overall shape is an outlier
      (typical of legacy/irrelevant rules that no longer fit the policy);
    * ``check_policy_anomalies``   — rules that break the intended policy
      structure (action/chain/interface pattern is an outlier);
    * ``check_counter_anomalies``  — rules whose traffic counters deviate from
      the norm (requires an external ``counters`` input).

All three are pure, fast and reproducible (fixed random seed). They complement
— they do not replace — the static checks.
"""

from __future__ import annotations

import logging
from typing import List, Sequence, Union

from .isoforest import IsolationForest
from .rules import FilterRule
from .schemas import Finding, FindingSeverity, RISK_RANK

logger = logging.getLogger(__name__)

Number = Union[int, float]

#: Minimum number of rules before ML anomaly detection is meaningful.
MIN_RULES_FOR_ML = 4

#: Cap the number of findings any single ML check emits (noise control).
MAX_FINDINGS_PER_CHECK = 10

#: Anomaly threshold for Isolation Forest scores (lower = more isolated).
ML_THRESHOLD = 0.75


# --- feature extraction ---------------------------------------------------------


def _chain_code(chain: str | None) -> float:
    """Numerically encode a chain for the feature vector."""
    return {"input": 0.0, "forward": 1.0, "output": 2.0}.get((chain or "").lower(), 3.0)


def _action_code(action: str | None) -> float:
    return {"accept": 0.0, "drop": 1.0, "reject": 2.0, "tarpit": 3.0}.get(
        (action or "").lower(), 4.0
    )


def rule_feature_vector(rule: FilterRule) -> List[float]:
    """Structural feature vector for a rule (used by outdated-rule detection).

    The vector encodes *what the rule matches and does*, independent of values:
    action, chain, and the presence of each matcher dimension.
    """
    return [
        _action_code(rule.action),
        _chain_code(rule.chain),
        1.0 if rule.param("protocol") else 0.0,
        1.0 if rule.param("src-address") else 0.0,
        1.0 if rule.param("src-address-list") else 0.0,
        1.0 if rule.param("dst-address") else 0.0,
        1.0 if rule.param("dst-address-list") else 0.0,
        1.0 if rule.param("src-port") else 0.0,
        1.0 if rule.param("dst-port") else 0.0,
        1.0 if rule.param("in-interface") else 0.0,
        1.0 if rule.param("in-interface-list") else 0.0,
        1.0 if rule.param("out-interface") else 0.0,
        1.0 if rule.param("out-interface-list") else 0.0,
        1.0 if rule.param("connection-state") else 0.0,
        1.0 if rule.param("icmp-options") else 0.0,
        float(len(rule.matchers())),
    ]


def policy_feature_vector(rule: FilterRule) -> List[float]:
    """Policy-structure feature vector (used by policy-anomaly detection).

    Focuses on the *policy shape*: action, chain, statefulness, management
    restriction, and interface targeting — the dimensions that define how a
    policy is organised, independent of specific ports/addresses.
    """
    has_state = bool(rule.param("connection-state"))
    has_mgmt = bool(rule.param("in-interface-list"))
    return [
        _action_code(rule.action),
        _chain_code(rule.chain),
        1.0 if has_state else 0.0,
        1.0 if has_mgmt else 0.0,
        1.0 if rule.param("in-interface") else 0.0,
        1.0 if rule.param("out-interface") else 0.0,
        1.0 if rule.param("out-interface-list") else 0.0,
    ]


def counter_feature_vector(rule: FilterRule, count: float) -> List[float]:
    """Combine the traffic counter with structural features for stability."""
    return [count] + rule_feature_vector(rule)


# --- helpers -------------------------------------------------------------------


def _make_finding(
    rule: FilterRule,
    *,
    title: str,
    description: str,
    remediation: str,
    severity: FindingSeverity,
) -> Finding:
    return Finding(
        severity=severity,
        rule_snippet=rule.raw,
        issue_title=title,
        description=description,
        remediation_cli=remediation,
    )


def _top_anomalies(
    rules: List[FilterRule],
    features: List[Sequence[Number]],
    *,
    check_name: str,
    title: str,
    description: str,
    remediation: str,
    severity: FindingSeverity,
) -> List[Finding]:
    """Run Isolation Forest on `features` and build findings for top outliers."""
    if len(rules) < MIN_RULES_FOR_ML:
        return []
    forest = IsolationForest(
        n_estimators=200, max_depth=64, random_state=0, threshold=ML_THRESHOLD
    ).fit(list(features))
    indices = forest.find_anomalies(list(features))[:MAX_FINDINGS_PER_CHECK]
    logger.info("%s: %d anomaly(ies) in %d rule(s)", check_name, len(indices), len(rules))
    return [
        _make_finding(rules[i], title=title, description=description,
                      remediation=remediation, severity=severity)
        for i in indices
    ]


# --- checks --------------------------------------------------------------------


def check_outdated_rules(rules: List[FilterRule]) -> List[Finding]:
    """Flag rules that are structurally atypical of the rest of the policy.

    A rule that differs from the bulk of its peers in many matcher dimensions
    is a prime candidate for being legacy or no longer relevant.
    """
    features = [rule_feature_vector(r) for r in rules]
    return _top_anomalies(
        rules,
        features,
        check_name="check_outdated_rules",
        title="Potentially outdated rule (structural outlier)",
        description=(
            "Isolation Forest anomaly detection: this rule's overall structure "
            "(combination of action, chain and matcher dimensions) is a clear "
            "outlier compared to the rest of the policy. Such rules are often "
            "legacy entries added years ago that no longer reflect the current "
            "intent. Review whether it is still needed and remove or update it."
        ),
        remediation=(
            "# confirm the rule is still required, then either keep (update the\n"
            "# comment) or remove it:  /ip firewall filter delete <rule-id>"
        ),
        severity="LOW",
    )


def check_policy_anomalies(rules: List[FilterRule]) -> List[Finding]:
    """Flag rules that deviate from the policy's action/chain/interface pattern."""
    features = [policy_feature_vector(r) for r in rules]
    return _top_anomalies(
        rules,
        features,
        check_name="check_policy_anomalies",
        title="Policy anomaly (unusual action/chain/interface pattern)",
        description=(
            "Isolation Forest anomaly detection: this rule breaks the usual "
            "pattern of actions, chains and interface targeting used by the "
            "rest of the policy. It may be a misconfigured rule or an exception "
            "that should be documented. Verify it was added intentionally."
        ),
        remediation=(
            "# if unintended, restrict or remove the rule:  "
            "/ip firewall filter set <rule-id> <corrected-params>"
        ),
        severity="LOW",
    )


def check_counter_anomalies(
    rules: List[FilterRule],
    counters: dict[str, Number] | None,
) -> List[Finding]:
    """Flag rules whose traffic counters are statistically abnormal.

    `counters` maps rule index (as string) to a numeric traffic counter. Rules
    missing a counter are treated as 0. Anomalies indicate rules receiving far
    more (or less) traffic than their peers — possibly misdirected traffic,
    an unexpected service, or a rule that no longer sees traffic.
    """
    if not counters:
        return []
    features = [
        counter_feature_vector(r, float(counters.get(str(i), 0)))
        for i, r in enumerate(rules)
    ]
    return _top_anomalies(
        rules,
        features,
        check_name="check_counter_anomalies",
        title="Traffic counter anomaly (statistical outlier)",
        description=(
            "Isolation Forest anomaly detection on traffic counters: this rule's "
            "counter is a statistical outlier relative to its peers. It may be "
            "receiving far more or less traffic than expected — investigate for "
            "misdirected traffic, an unexpected service, or a stale rule."
        ),
        remediation=(
            "# inspect the rule's traffic and compare with expected volumes:  "
            "ip -s firewall filter list  # or check /ip traffic counters"
        ),
        severity="LOW",
    )


# --- entry point ---------------------------------------------------------------


class MLAuditResult:
    """Result of the ML layer: findings + deterministic risk level."""

    def __init__(self, findings: List[Finding]):
        self.findings = findings
        self.risk = _max_severity(findings)


def _max_severity(findings: List[Finding]) -> str:
    best = "LOW"
    for f in findings:
        if RISK_RANK[f.severity] > RISK_RANK[best]:
            best = f.severity
    return best


def run_ml_audit(
    rules: List[FilterRule],
    counters: dict[str, Number] | None = None,
) -> MLAuditResult:
    """Run all ML checks and return the combined result with a risk level."""
    findings: List[Finding] = []
    if len(rules) >= MIN_RULES_FOR_ML:
        findings.extend(check_outdated_rules(rules))
        findings.extend(check_policy_anomalies(rules))
    findings.extend(check_counter_anomalies(rules, counters))
    return MLAuditResult(findings)
    return [count] + rule_feature_vector(rule)
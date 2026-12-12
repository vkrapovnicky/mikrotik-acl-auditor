"""Unit tests for the scikit-learn-backed Isolation Forest (app/isoforest.py)."""

from __future__ import annotations

import pytest

from app.isoforest import (
    IsolationForest,
    avg_unsuccessful_path,
    harmonic,
)


# --- pure math helpers ----------------------------------------------------------


def test_harmonic_values() -> None:
    assert harmonic(0) == 0.0
    assert harmonic(-3) == 0.0
    assert harmonic(1) == pytest.approx(1.0)
    assert harmonic(2) == pytest.approx(1.5)
    # H(10) = 2.9289682539682538
    assert harmonic(10) == pytest.approx(2.9289682539682538)


def test_avg_unsuccessful_path() -> None:
    assert avg_unsuccessful_path(1) == 0.0
    assert avg_unsuccessful_path(2) == 1.0
    assert avg_unsuccessful_path(10) == pytest.approx(3.8579365079365084)


# --- behaviour -----------------------------------------------------------------


def test_isolates_a_clear_outlier() -> None:
    # 10 clustered points along a line, one far-away outlier at index 10.
    X = [[float(i), float(100 - i)] for i in range(10)] + [[1000.0, -990.0]]
    forest = IsolationForest(n_estimators=200, max_depth=64, random_state=0).fit(X)
    scores = forest.scores(X)
    # the outlier must have the lowest score of all
    assert scores[10] == min(scores)
    # and it must be the only anomaly at the default threshold
    assert forest.find_anomalies(X) == [10]
    assert forest.is_anomaly(X)[10] is True
    assert all(not flag for i, flag in enumerate(forest.is_anomaly(X)) if i != 10)


def test_all_identical_data_has_no_anomalies() -> None:
    Y = [[1.0, 2.0]] * 5
    forest = IsolationForest().fit(Y)
    scores = forest.scores(Y)
    # every point scores 1.0 (normal) and none is flagged
    assert all(s == pytest.approx(1.0) for s in scores)
    assert forest.find_anomalies(Y) == []


def test_single_point_is_not_anomalous() -> None:
    forest = IsolationForest().fit([[5.0, 6.0]])
    assert forest.scores([[5.0, 6.0]]) == [pytest.approx(1.0)]
    assert forest.find_anomalies([[5.0, 6.0]]) == []


def test_scores_before_fit_raise() -> None:
    with pytest.raises(RuntimeError):
        IsolationForest().scores([[1.0]])


def test_fit_on_empty_raises() -> None:
    with pytest.raises(ValueError):
        IsolationForest().fit([])


def test_reproducibility_with_same_seed() -> None:
    X = [[float(i), float(i * i % 7)] for i in range(40)] + [[999.0, -50.0]]
    a = IsolationForest(n_estimators=100, random_state=42).fit(X)
    b = IsolationForest(n_estimators=100, random_state=42).fit(X)
    assert a.scores(X) == b.scores(X)
    # different seed may change the exact scores, but the same outlier is
    # robustly the most isolated
    c = IsolationForest(n_estimators=100, random_state=7).fit(X)
    assert c.scores(X)[40] == min(c.scores(X))
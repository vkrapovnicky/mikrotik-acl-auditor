"""Isolation Forest — a thin wrapper over ``scikit-learn.ensemble.IsolationForest``.

Rather than re-implementing the algorithm, we delegate the random-forest
construction to scikit-learn (the battle-tested reference) and keep only the
*auditor-facing* contract that :mod:`app.ml_checks` and the tests rely on:

    * ``fit(X)`` / ``scores(X)`` / ``is_anomaly(X)`` / ``find_anomalies(X)``;
    * an anomaly score on the classic paper scale where **lower is more
      anomalous** and a "normal" point scores ~1.0 (see :func:`_to_path_score`);
    * a ``threshold`` (default 0.75) that ``find_anomalies`` uses to cut the list.

Score convention. scikit-learn's ``score_samples`` returns
``-2 ** (-E[h(x)] / c(n))`` (range ``[-1, 0)``; lower = more anomalous). We map
it back to ``E[h(x)] / c(n)`` via ``-log2(-score)`` so a "normal" point scores
~1.0 and an easily-isolated outlier scores < 1.0 — the exact convention the
``threshold = 0.75`` rule in :mod:`app.ml_checks` was written against.

``max_depth`` is accepted for backward compatibility but is not forwarded to
scikit-learn, whose trees are bounded by ``max_samples`` rather than an explicit
depth.
"""

from __future__ import annotations

import warnings
from typing import List, Sequence, Union

import numpy as np
from sklearn.ensemble import IsolationForest as _SKLIsolationForest

Number = Union[int, float]

DEFAULT_N_ESTIMATORS = 100
DEFAULT_MAX_DEPTH = 64
DEFAULT_RANDOM_STATE = 0
DEFAULT_THRESHOLD = 0.75


def harmonic(n: int) -> float:
    """Harmonic number H(n) = 1 + 1/2 + ... + 1/n; 0 for n <= 0."""
    if n <= 0:
        return 0.0
    return sum(1.0 / i for i in range(1, n + 1))


def avg_unsuccessful_path(n: int) -> float:
    """Average path length of an unsuccessful search in a random BST.

    Used to normalise the raw path length so that a 'normal' point scores
    ≈1 and an easily-isolated anomalous point scores < 1.
    """
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (harmonic(n - 1) - (n - 1) / n)


def _to_path_score(sk_scores: np.ndarray) -> List[float]:
    """Map scikit-learn scores to the classic ``E[h]/c(n)`` scale.

    scikit-learn ``score_samples`` = ``-2 ** (-E[h]/c(n))`` (range ``[-1, 0)``).
    ``-log2(-score)`` inverts it to ``E[h]/c(n)``: a "normal" point scores ~1.0,
    a dense point scores > 1.0, and a well-isolated outlier scores toward 0.
    The lower the result, the more anomalous the point.
    """
    # score_samples is in [-1, 0); clamp so -log2 stays finite (never hits 0).
    clamped = np.clip(np.asarray(sk_scores, dtype=float), -1.0, -1e-12)
    return (-np.log2(-clamped)).astype(float).tolist()


class IsolationForest:
    """Random-forest anomaly detector backed by :mod:`sklearn.ensemble`.

    Usage:
        ```
        forest = IsolationForest(n_estimators=100, max_depth=64, random_state=0)
        forest.fit(X)
        scores = forest.scores(X)   # lower = more anomalous, ~1.0 = normal
        anomalies = forest.find_anomalies(X)   # score < threshold (default 0.75)
        ```
    """

    def __init__(
        self,
        n_estimators: int = DEFAULT_N_ESTIMATORS,
        max_depth: int = DEFAULT_MAX_DEPTH,
        random_state: int = DEFAULT_RANDOM_STATE,
        threshold: float = DEFAULT_THRESHOLD,
    ) -> None:
        self.n_estimators = n_estimators
        # Accepted for backward compatibility; scikit-learn's IsolationForest has
        # no max_depth knob (its trees are bounded by max_samples). Kept so the
        # existing call sites (ml_checks, tests) stay unchanged.
        self.max_depth = max_depth
        self.random_state = random_state
        self.threshold = threshold
        self._model: _SKLIsolationForest | None = None

    def fit(self, X: List[Sequence[Number]]) -> "IsolationForest":
        if not X:
            raise ValueError("X must be a non-empty list of vectors")
        model = _SKLIsolationForest(
            n_estimators=self.n_estimators,
            random_state=self.random_state,
        )
        # scikit-learn warns when a feature column has zero variance (e.g. a
        # constant feature); harmless for our feature vectors, so keep logs clean.
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=UserWarning)
            model.fit(X)
        self._model = model
        return self

    def scores(self, X: List[Sequence[Number]]) -> List[float]:
        if self._model is None:
            raise RuntimeError("call fit() before scores()")
        return _to_path_score(self._model.score_samples(X))

    def is_anomaly(self, X: List[Sequence[Number]]) -> List[bool]:
        """Boolean mask: True where score < threshold (anomalous)."""
        sc = self.scores(X)
        return [s < self.threshold for s in sc]

    def find_anomalies(self, X: List[Sequence[Number]]) -> List[int]:
        """Indices of anomalous points (score < threshold), sorted by score."""
        sc = self.scores(X)
        idx = [i for i, s in enumerate(sc) if s < self.threshold]
        idx.sort(key=lambda i: sc[i])
        return idx
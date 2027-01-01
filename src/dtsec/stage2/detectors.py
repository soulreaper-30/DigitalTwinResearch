"""Stage 2 anomaly detectors: M1 robust median/MAD, M2 Isolation Forest, M3 temporal fallback.

Strictly fitted ONLY on normal-only Training Dataset 1 chronological fit window.
Thresholds calibrated ONLY on the normal-only calibration window.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.linear_model import Ridge
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


@dataclass
class M1RobustStatDetector:
    """M1: Per-feature median/MAD robust z-score detector."""

    mad_eps: float = 1e-6
    scale_factor: float = 1.4826
    quantile_calibration: float = 0.99
    detector_id: str = "M1_robust_median_mad"
    model_version: str = "1.0.0"

    def fit(self, x_fit: np.ndarray) -> "M1RobustStatDetector":
        self.medians_ = np.nanmedian(x_fit, axis=0)
        abs_dev = np.abs(x_fit - self.medians_)
        mads = np.nanmedian(abs_dev, axis=0) * self.scale_factor
        self.scales_ = np.where(mads > self.mad_eps, mads, 1.0)
        self.active_mask_ = mads > self.mad_eps
        return self

    def score_and_contrib(self, x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        z = np.abs((x - self.medians_) / self.scales_)
        z = np.where(np.isfinite(z), z, 0.0)
        z[:, ~self.active_mask_] = 0.0
        scores = np.max(z, axis=1)
        return scores, z

    def calibrate_threshold(self, x_cal: np.ndarray) -> float:
        cal_scores, _ = self.score_and_contrib(x_cal)
        self.threshold_ = float(np.quantile(cal_scores, self.quantile_calibration))
        return self.threshold_


@dataclass
class M2IsolationForestDetector:
    """M2: Unsupervised Isolation Forest baseline with fixed random seed."""

    seed: int = 42
    n_estimators: int = 200
    max_samples: str | int | float = "auto"
    contamination: str | float = "auto"
    quantile_calibration: float = 0.99
    model_version: str = "1.0.0"

    @property
    def detector_id(self) -> str:
        return f"M2_isolation_forest_seed{self.seed}"

    def fit(self, x_fit: np.ndarray) -> "M2IsolationForestDetector":
        self.pipeline_ = Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                (
                    "clf",
                    IsolationForest(
                        n_estimators=self.n_estimators,
                        max_samples=self.max_samples,
                        contamination=self.contamination,
                        random_state=self.seed,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        self.pipeline_.fit(x_fit)
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        # Negate decision_function so higher score = more anomalous
        return -self.pipeline_.decision_function(x)

    def calibrate_threshold(self, x_cal: np.ndarray) -> float:
        cal_scores = self.score(x_cal)
        self.threshold_ = float(np.quantile(cal_scores, self.quantile_calibration))
        return self.threshold_


@dataclass
class M3TemporalResidualDetector:
    """M3 fallback: Multi-lag Ridge temporal prediction residual (NOT physics-informed!)."""

    lags: tuple[int, ...] = (1, 2, 3)
    alpha: float = 1.0
    quantile_calibration: float = 0.99
    detector_id: str = "M3_temporal_ridge_residual_FALLBACK"
    model_version: str = "1.0.0"

    def _build_lag_matrix(self, x: np.ndarray) -> np.ndarray:
        n, d = x.shape
        blocks = []
        for lag in self.lags:
            shifted = np.vstack([np.repeat(x[[0]], lag, axis=0), x[:-lag]])
            blocks.append(shifted)
        return np.hstack(blocks)

    def fit(self, x_fit: np.ndarray) -> "M3TemporalResidualDetector":
        self.imputer_ = SimpleImputer(strategy="median")
        self.scaler_ = StandardScaler()
        xs = self.scaler_.fit_transform(self.imputer_.fit_transform(x_fit))
        max_lag = max(self.lags)
        x_lag = self._build_lag_matrix(xs)[max_lag:]
        y_tgt = xs[max_lag:]
        self.model_ = Ridge(alpha=self.alpha)
        self.model_.fit(x_lag, y_tgt)
        preds = self.model_.predict(x_lag)
        resid = np.abs(y_tgt - preds)
        self.resid_scale_ = np.maximum(np.median(resid, axis=0) * 1.4826, 0.05)
        return self

    def score_and_contrib(self, x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        xs = self.scaler_.transform(self.imputer_.transform(x))
        x_lag = self._build_lag_matrix(xs)
        preds = self.model_.predict(x_lag)
        resid = np.abs(xs - preds) / self.resid_scale_
        # First max(lags) rows lack full history; zero out strictly so no wraparound artifact
        resid[: max(self.lags)] = 0.0
        scores = np.sqrt(np.mean(resid**2, axis=1))
        return scores, resid

    def calibrate_threshold(self, x_cal: np.ndarray) -> float:
        cal_scores, _ = self.score_and_contrib(x_cal)
        self.threshold_ = float(np.quantile(cal_scores[max(self.lags) :], self.quantile_calibration))
        return self.threshold_


def top_k_feature_names(
    contrib_row: np.ndarray,
    feature_names: list[str],
    k: int = 3,
) -> list[str]:
    """Return top-k actually computed contributing feature names for an alert."""
    order = np.argsort(contrib_row)[::-1][:k]
    return [feature_names[int(i)] for i in order]

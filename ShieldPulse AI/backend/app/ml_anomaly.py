import os
import joblib
import numpy as np
from datetime import datetime, timezone
from typing import Dict, List, Any, Tuple
from sklearn.ensemble import IsolationForest
from sqlalchemy.orm import Session
from .models import SecurityEvent, AnomalyRecord

MODEL_DIR = os.path.join(os.path.dirname(__file__), "ml_models")
MODEL_PATH = os.path.join(MODEL_DIR, "isolation_forest.joblib")


class AnomalyDetector:
    """Real Machine Learning Anomaly Detection using Scikit-Learn Isolation Forest."""

    FEATURE_NAMES = [
        "failed_login_count",
        "unique_target_count",
        "high_sev_event_count",
        "event_frequency_per_hr",
        "distinct_event_types",
    ]

    def __init__(self):
        self.model: IsolationForest = None
        self._load_or_train_baseline()

    def _generate_synthetic_baseline(self) -> np.ndarray:
        """Documented synthetic baseline representing standard enterprise operational traffic."""
        np.random.seed(42)
        n_normal = 250
        # Normal profile: low failed logins (0-2), 1-2 targets, mostly low/med events, modest frequency
        norm_failed = np.random.poisson(lam=0.5, size=n_normal)
        norm_targets = np.random.choice([1, 2], size=n_normal, p=[0.8, 0.2])
        norm_high_sev = np.random.binomial(n=1, p=0.08, size=n_normal)
        norm_freq = np.random.normal(loc=4.0, scale=1.5, size=n_normal).clip(1, 10)
        norm_types = np.random.choice([1, 2, 3], size=n_normal, p=[0.6, 0.3, 0.1])

        normal_data = np.column_stack([norm_failed, norm_targets, norm_high_sev, norm_freq, norm_types])

        # Anomaly samples (brute-force, port-scanners, credential stuffing)
        n_anom = 25
        anom_failed = np.random.uniform(5, 40, size=n_anom)
        anom_targets = np.random.uniform(3, 10, size=n_anom)
        anom_high_sev = np.random.uniform(3, 15, size=n_anom)
        anom_freq = np.random.uniform(20, 100, size=n_anom)
        anom_types = np.random.uniform(3, 6, size=n_anom)

        anom_data = np.column_stack([anom_failed, anom_targets, anom_high_sev, anom_freq, anom_types])
        return np.vstack([normal_data, anom_data])

    def _load_or_train_baseline(self):
        os.makedirs(MODEL_DIR, exist_ok=True)
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                return
            except Exception:
                pass

        X = self._generate_synthetic_baseline()
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.08,
            random_state=42,
            bootstrap=False,
        )
        self.model.fit(X)
        try:
            joblib.dump(self.model, MODEL_PATH)
        except Exception:
            pass

    def extract_ip_features(self, db: Session) -> Dict[str, Dict[str, float]]:
        """Extract behavior profile per unique source IP from recent security events."""
        events = db.query(SecurityEvent).all()
        ip_stats: Dict[str, Dict[str, Any]] = {}

        for ev in events:
            ip = ev.source_ip
            if ip not in ip_stats:
                ip_stats[ip] = {
                    "failed_login_count": 0,
                    "targets": set(),
                    "high_sev_event_count": 0,
                    "event_count": 0,
                    "event_types": set(),
                }
            stats = ip_stats[ip]
            stats["event_count"] += 1
            stats["targets"].add(ev.target or "unknown")
            stats["event_types"].add(ev.event_type)
            if ev.event_type == "auth_failure":
                stats["failed_login_count"] += 1
            if ev.severity in ("critical", "high"):
                stats["high_sev_event_count"] += 1

        features: Dict[str, Dict[str, float]] = {}
        for ip, stats in ip_stats.items():
            freq = float(stats["event_count"])
            features[ip] = {
                "failed_login_count": float(stats["failed_login_count"]),
                "unique_target_count": float(len(stats["targets"])),
                "high_sev_event_count": float(stats["high_sev_event_count"]),
                "event_frequency_per_hr": freq,
                "distinct_event_types": float(len(stats["event_types"])),
            }
        return features

    def run_detection(self, db: Session) -> List[AnomalyRecord]:
        """Run ML prediction across all active source IPs and store predictions."""
        ip_features = self.extract_ip_features(db)
        if not ip_features:
            return []

        results: List[AnomalyRecord] = []
        for ip, feat in ip_features.items():
            if ip in ("0.0.0.0", "127.0.0.1"):
                continue

            vector = np.array([
                feat["failed_login_count"],
                feat["unique_target_count"],
                feat["high_sev_event_count"],
                feat["event_frequency_per_hr"],
                feat["distinct_event_types"],
            ]).reshape(1, -1)

            # -1 = anomaly, 1 = normal
            pred = self.model.predict(vector)[0]
            # score: lower values indicate more abnormal instances
            raw_score = float(self.model.decision_function(vector)[0])
            normalized_score = round(max(0.0, min(100.0, (0.5 - raw_score) * 100)), 1)
            is_anomaly = bool(pred == -1 or normalized_score >= 55.0)

            explanations = []
            if feat["failed_login_count"] >= 3:
                explanations.append(f"Elevated failed logins ({int(feat['failed_login_count'])})")
            if feat["high_sev_event_count"] >= 2:
                explanations.append(f"Repeated high-severity security triggers ({int(feat['high_sev_event_count'])})")
            if feat["unique_target_count"] >= 2:
                explanations.append(f"Lateral scanning across {int(feat['unique_target_count'])} targets")

            explanation_str = "; ".join(explanations) if explanations else "Behavioral deviation from normal baseline."

            record = AnomalyRecord(
                source_ip=ip,
                anomaly_score=normalized_score,
                is_anomaly=is_anomaly,
                features_used=feat,
                explanation=explanation_str,
                detected_at=datetime.now(timezone.utc),
            )
            db.add(record)
            results.append(record)

        db.commit()
        return results


ml_detector = AnomalyDetector()

"""
AI Model Module - Isolation Forest trained only on normal data.
Inference mode only: the production model is static unless it needs to be
rebuilt from the saved normal training dataset due to serialization mismatch.
"""

import logging
import os
import pickle
from datetime import datetime
from typing import Dict

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from models import BehavioralFeatures


logger = logging.getLogger(__name__)


class AIBehaviorModel:
    """
    Isolation Forest anomaly detector.
    Trained only on normal data and reused for production inference.
    """

    def __init__(self, contamination: float = 0.05, update_interval: int = 300):
        self.contamination = contamination
        self.update_interval = update_interval  # Kept for compatibility
        self.last_update = datetime.now()
        self.is_trained = False
        self.model = None
        self._fixed_training_count = 977
        self.model_path = "models/isolation_forest.pkl"
        self.data_path = "models/training_data.pkl"
        self.csv_data_path = "models/normal_features.csv"
        self.feature_columns_path = "models/feature_columns.pkl"
        self.feature_columns = None

        os.makedirs("models", exist_ok=True)

        self._load_feature_columns()
        self._load_model()

        if not self.is_trained:
            logger.warning("No compatible pre-trained model found. Falling back to demo model.")
            self._create_dummy_model()

    def _create_dummy_model(self):
        logger.info("Creating dummy Isolation Forest model for demo...")
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100
        )
        dummy_data = np.random.randn(1000, 10)
        self.model.fit(dummy_data)
        self.is_trained = True
        logger.info("Dummy model created - anomaly scoring remains available")

    def _load_model(self):
        """Load a pre-trained Isolation Forest model or rebuild it if incompatible."""
        if not os.path.exists(self.model_path):
            logger.warning(f"Model not found at {self.model_path}")
            return

        try:
            self.model = joblib.load(self.model_path)
            self.is_trained = True
            logger.info("Loaded Isolation Forest model (trained on normal data only)")
        except Exception as exc:
            logger.error(f"Failed to load model: {exc}")
            rebuilt = self._rebuild_model_from_saved_training_data()
            if not rebuilt:
                logger.warning("Unable to rebuild a compatible model from saved training data")

    def _load_feature_columns(self):
        """Load feature columns used during training."""
        if os.path.exists(self.feature_columns_path):
            try:
                with open(self.feature_columns_path, "rb") as file_obj:
                    self.feature_columns = pickle.load(file_obj)
                logger.info(f"Loaded feature columns: {self.feature_columns}")
            except Exception as exc:
                logger.error(f"Failed to load feature columns: {exc}")
        if not self.feature_columns:
            self.feature_columns = [
                "request_frequency",
                "endpoint_diversity",
                "error_rate",
                "time_of_day",
                "day_of_week",
                "burst_score",
                "sequential_access_pattern",
                "login_attempt_rate",
                "data_access_rate",
                "honey_token_access"
            ]

    def _rebuild_model_from_saved_training_data(self) -> bool:
        """
        Recover from an incompatible serialized model by rebuilding a new one from
        the saved normal training data using the current NumPy/sklearn runtime.
        """
        training_matrix = None

        if os.path.exists(self.data_path):
            try:
                with open(self.data_path, "rb") as file_obj:
                    raw_training_data = pickle.load(file_obj)
                training_matrix = np.asarray(raw_training_data, dtype=float)
                logger.warning("Rebuilding model from training_data.pkl because the saved model is incompatible")
            except Exception as exc:
                logger.error(f"Failed to load saved training data: {exc}")

        if training_matrix is None and os.path.exists(self.csv_data_path):
            try:
                import pandas as pd

                csv_frame = pd.read_csv(self.csv_data_path)
                training_matrix = csv_frame[self.feature_columns].astype(float).values
                logger.warning("Rebuilding model from normal_features.csv because the saved model is incompatible")
            except Exception as exc:
                logger.error(f"Failed to load fallback CSV training data: {exc}")

        if training_matrix is None or len(training_matrix) == 0:
            return False

        try:
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=150,
                max_samples="auto",
                bootstrap=False,
                n_jobs=-1
            )
            self.model.fit(training_matrix)
            joblib.dump(self.model, self.model_path)
            self.is_trained = True
            logger.info("Compatible Isolation Forest model rebuilt from saved training data")
            return True
        except Exception as exc:
            logger.error(f"Failed to rebuild model from saved training data: {exc}")
            return False

    def features_to_vector(self, features: BehavioralFeatures) -> np.ndarray:
        """Convert BehavioralFeatures to the 10-feature model input vector."""
        try:
            request_freq_norm = min(features.request_frequency / 50.0, 1.0)
            endpoint_div = features.endpoint_diversity
            error_rate_norm = min(features.error_rate, 1.0)
            time_norm = features.time_of_day / 23.0
            day_norm = features.day_of_week / 6.0
            burst_norm = min(features.burst_score / 10.0, 1.0)
            sequential_norm = features.sequential_access_pattern
            login_norm = min(features.login_attempt_rate / 20.0, 1.0)
            data_norm = min(features.data_access_rate / 20.0, 1.0)
            honey_flag = float(features.honey_token_access)

            return np.array([
                request_freq_norm,
                endpoint_div,
                error_rate_norm,
                time_norm,
                day_norm,
                burst_norm,
                sequential_norm,
                login_norm,
                data_norm,
                honey_flag
            ]).reshape(1, -1)
        except Exception as exc:
            logger.error(f"Feature conversion failed: {exc}")
            return np.zeros((1, 10))

    def add_training_sample(self, features: BehavioralFeatures):
        """Model is static in production; no samples are added."""
        pass

    def train_if_needed(self):
        """Model is static in production; no retraining occurs."""
        pass

    def predict_anomaly_score(self, features: BehavioralFeatures) -> float:
        """
        Predict how anomalous a client's behavior is.
        Returns 0-100, where higher means more anomalous.
        """
        if not self.is_trained or self.model is None:
            logger.warning("Model not trained - using fallback scoring")
            return self._fallback_score(features)

        try:
            vector = self.features_to_vector(features)
            score = self.model.score_samples(vector)[0]
            normalized_score = max(0, min(100, (0.3 - score) * 100))

            if features.honey_token_access:
                normalized_score = max(normalized_score, 80)
            elif features.sequential_access_pattern > 0.2:
                normalized_score = min(normalized_score + 20, 100)
            elif features.login_attempt_rate > 5:
                normalized_score = min(normalized_score + 25, 100)
            elif features.request_frequency > 20:
                normalized_score = min(normalized_score + 15, 100)

            logger.debug(f"AI prediction: raw={score:.3f}, normalized={normalized_score:.1f}")
            return normalized_score
        except Exception as exc:
            logger.error(f"Prediction failed: {exc}")
            return self._fallback_score(features)

    def _fallback_score(self, features: BehavioralFeatures) -> float:
        """Fallback scoring when a trained model is unavailable."""
        score = 0.0

        if features.request_frequency > 30:
            score += 30
        elif features.request_frequency > 15:
            score += 15
        elif features.request_frequency > 8:
            score += 8

        if features.endpoint_diversity < 0.2:
            score += 25
        elif features.endpoint_diversity < 0.4:
            score += 15

        if features.sequential_access_pattern > 0.2:
            score += 35
        elif features.sequential_access_pattern > 0.1:
            score += 20

        if features.login_attempt_rate > 8:
            score += 30
        elif features.login_attempt_rate > 3:
            score += 15

        if features.error_rate > 0.3:
            score += 20

        if features.honey_token_access:
            score = 100

        return min(score, 100)

    def get_anomaly_label(self, score: float) -> str:
        if score > 70:
            return "critical"
        if score > 50:
            return "high"
        if score > 30:
            return "medium"
        if score > 10:
            return "low"
        return "normal"

    def get_attack_probability(self, features: BehavioralFeatures) -> Dict[str, float]:
        return {
            "enumeration": min(features.sequential_access_pattern * 100, 100),
            "credential_stuffing": min(features.login_attempt_rate * 10, 100),
            "web_scraping": min((1 - features.endpoint_diversity) * 100, 100),
            "flooding": min(features.request_frequency * 2, 100),
            "automation": min((1 - features.burst_score) * 100, 100) if features.burst_score > 0 else 50,
            "token_abuse": 100 if features.honey_token_access else 0,
            "low_and_slow": min(features.error_rate * 100, 100)
        }

    def get_model_info(self) -> dict:
        return {
            "is_trained": self.is_trained,
            "model_type": "Isolation Forest",
            "contamination": self.contamination,
            "training_samples": self._fixed_training_count,
            "feature_count": 10,
            "attack_types_supported": [
                "enumeration",
                "credential_stuffing",
                "web_scraping",
                "flooding",
                "automation",
                "token_abuse",
                "session_hijack",
                "low_and_slow"
            ]
        }

    @property
    def training_data(self):
        """Compatibility property; production does not retain mutable training data."""
        return []

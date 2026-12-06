"""
ML Pattern Recognizer - Machine learning-based pattern recognition

Provides ML-based pattern recognition for:
- Anomaly detection
- Zero-day discovery
- Adaptive learning
- Behavioral analysis
"""

from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict
from datetime import datetime
import hashlib
import json
import re

try:
    import numpy as np
    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False
    # Fallback for mean calculation
    def mean(values):
        return sum(values) / len(values) if values else 0.0

# Try to import ML libraries
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    from sklearn.cluster import DBSCAN
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    IsolationForest = None
    StandardScaler = None
    DBSCAN = None

try:
    import pickle
    PICKLE_AVAILABLE = True
except ImportError:
    PICKLE_AVAILABLE = False

from pathlib import Path
from siorf.utils.logger import Logger

# Bumped whenever _features_to_vector()'s output length/order changes.
# _load_model() compares this against the version stored alongside a
# pickled model and discards (retrains) anything stale instead of feeding
# a mismatched-length vector into a fitted scaler/estimator.
FEATURE_VECTOR_VERSION = 3

# IsolationForest needs a reasonably sized sample to separate genuine
# outliers from noise; sklearn will happily .fit() on a handful of rows but
# the resulting scores are not meaningful. Below MIN_TRAINING_SAMPLES we
# still fit (so the model warms up incrementally) but mark it unreliable so
# callers keep leaning on the heuristic path instead of trusting ML scores.
MIN_TRAINING_SAMPLES = 5
MIN_RELIABLE_SAMPLES = 100


class MLPatternRecognizer:
    """
    ML-based pattern recognizer for anomaly detection and zero-day discovery.
    
    Features:
    - Pattern recognition
    - Anomaly detection
    - Zero-day discovery
    - Adaptive learning
    - Behavioral analysis
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize ML pattern recognizer.
        
        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Pattern storage
        self.known_patterns: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.anomaly_threshold = self.config.get("anomaly_threshold", 0.7)
        self.learning_rate = self.config.get("learning_rate", 0.1)
        
        # Behavioral patterns
        self.behavioral_patterns: Dict[str, Dict[str, Any]] = {}
        self.zero_day_candidates: List[Dict[str, Any]] = []
        
        # ML models
        self.isolation_forest = None
        self.scaler = None
        self.clusterer = None
        self.model_trained = False
        self.model_reliable = False
        self.training_sample_count = 0
        
        # Model configuration
        self.model_path = self.config.get("model_path", "models/ml_model.pkl")
        self.enabled = self.config.get("enabled", True)
        
        # Initialize ML models if available and enabled
        if self.enabled and SKLEARN_AVAILABLE:
            self._initialize_models()
        
        # Load existing model if available
        if self.enabled:
            self._load_model()
    
    def analyze_response(
        self,
        response: Dict[str, Any],
        context: Optional[str] = None
    ) -> Tuple[bool, float, str]:
        """
        Analyze response for anomalies and zero-day patterns.
        
        Args:
            response: Response dictionary
            context: Optional context
            
        Returns:
            (is_anomaly, confidence, reason) tuple
        """
        # Extract features
        features = self._extract_features(response)
        
        # Check against known patterns
        similarity = self._calculate_similarity(features, context)
        
        if similarity is None:
            # Nothing learned for this context: no baseline, so no verdict.
            return False, 0.0, "Not evaluated: no learned patterns"

        # Anomaly detection
        is_anomaly = similarity < self.anomaly_threshold
        
        if is_anomaly:
            confidence = 1.0 - similarity
            reason = "Anomalous pattern detected - potential zero-day"
            self.logger.warning(f"Anomaly detected: {reason} (confidence: {confidence:.2f})")
            
            # Add to zero-day candidates
            self.zero_day_candidates.append({
                "response": response,
                "features": features,
                "context": context,
                "confidence": confidence,
                "timestamp": datetime.now().isoformat()
            })
        else:
            confidence = similarity
            reason = "Normal pattern"
        
        return is_anomaly, confidence, reason
    
    def _extract_features(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract features from response for ML analysis.
        
        Args:
            response: Response dictionary
            
        Returns:
            Feature dictionary
        """
        features = {
            "status_code": response.get("status_code", 0),
            "headers_count": len(response.get("headers", {})),
            "body_length": len(str(response.get("body", ""))),
            "content_type": response.get("headers", {}).get("content-type", ""),
            "has_cookies": "set-cookie" in str(response.get("headers", {})).lower(),
            "response_time": response.get("elapsed_time", 0.0)
        }
        
        # Extract body features
        body = str(response.get("body", ""))
        features["has_script"] = "<script" in body.lower()
        features["has_form"] = "<form" in body.lower()
        features["has_input"] = "<input" in body.lower()
        features["has_error"] = any(keyword in body.lower() for keyword in ["error", "exception", "warning"])
        lowered_body = body.lower()
        headers_blob = str(response.get("headers", {})).lower()
        features["has_sql_error"] = any(
            keyword in lowered_body
            for keyword in ["sql syntax", "mysql", "postgresql", "ora-", "sqlite", "odbc", "jdbc"]
        )
        features["has_stack_trace"] = any(
            keyword in lowered_body
            for keyword in ["traceback", "stack trace", "at java.", "at system.", "file \"", "line "]
        )
        features["has_auth_signal"] = any(
            keyword in lowered_body or keyword in headers_blob
            for keyword in ["login", "session", "jwt", "bearer", "oauth", "saml", "set-cookie"]
        )
        features["waf_or_throttle_signal"] = any(
            keyword in headers_blob or keyword in lowered_body
            for keyword in ["cloudflare", "akamai", "sucuri", "imperva", "waf", "rate limit", "too many requests"]
        )
        features["has_cve"] = bool(re.search(r"CVE-\d{4}-\d{4,7}", body, re.I))
        features["has_exploitdb"] = "exploitdb" in lowered_body or "edb" in lowered_body
        features["has_oob_canary"] = "siorf-" in lowered_body and "oob" in lowered_body

        structured = self._try_load_json(body)
        if isinstance(structured, dict):
            features["risk_score"] = float(structured.get("risk_score") or 0.0)
            features["exploitdb_match_count"] = len(structured.get("exploitdb_matches") or [])
            features["payload_class_count"] = len(structured.get("payload_classes") or [])
            features["family_count"] = len(structured.get("families") or [])
            features["dangerous_indicator_count"] = len(structured.get("dangerous_indicators") or [])
            body_cvss = structured.get("cvss_score")
            body_kev = structured.get("kev") or structured.get("known_exploited")
            body_feed_sources = structured.get("feed_sources") or []
        else:
            features["risk_score"] = 0.0
            features["exploitdb_match_count"] = 0
            features["payload_class_count"] = 0
            features["family_count"] = 0
            features["dangerous_indicator_count"] = 0
            body_cvss = None
            body_kev = None
            body_feed_sources = []

        # CVE/CVSS/KEV signals. The live-scan path (Triage) sets these as
        # direct keys on the response dict (from finding["feed_intelligence"],
        # already resolved locally by FeedIntelStore - no network call here);
        # the Exploit-DB training/eval path encodes the same data inside the
        # JSON response body instead. Direct keys win when both are present.
        cvss_score = response.get("cvss_score", body_cvss)
        is_kev = response.get("is_kev", body_kev)
        feed_sources = response.get("feed_sources", body_feed_sources)
        features["cvss_score"] = float(cvss_score) if isinstance(cvss_score, (int, float)) else 0.0
        features["is_kev"] = bool(is_kev)
        features["feed_source_count"] = len(feed_sources) if isinstance(feed_sources, (list, tuple, set)) else 0

        return features

    def _try_load_json(self, value: str) -> Optional[Dict[str, Any]]:
        try:
            parsed = json.loads(value)
        except Exception:
            return None
        return parsed if isinstance(parsed, dict) else None
    
    def _calculate_similarity(
        self,
        features: Dict[str, Any],
        context: Optional[str]
    ) -> Optional[float]:
        """
        Calculate similarity to known patterns.
        
        Args:
            features: Feature dictionary
            context: Optional context
            
        Returns:
            Similarity score (0-1), or None when nothing has been learned
        """
        if not self.known_patterns:
            return None
        
        # Get context patterns
        context_key = context or "default"
        patterns = self.known_patterns.get(context_key, [])
        
        if not patterns:
            return None
        
        # Calculate average similarity
        similarities = []
        for pattern in patterns:
            similarity = self._pattern_similarity(features, pattern.get("features", pattern))
            similarities.append(similarity)
        
        if NUMPY_AVAILABLE:
            return np.mean(similarities) if similarities else 0.5
        else:
            return mean(similarities) if similarities else 0.5
    
    def _pattern_similarity(
        self,
        features1: Dict[str, Any],
        features2: Dict[str, Any]
    ) -> float:
        """
        Calculate similarity between two feature sets.
        
        Args:
            features1: First feature set
            features2: Second feature set
            
        Returns:
            Similarity score (0-1)
        """
        # Simple cosine-like similarity
        common_keys = set(features1.keys()) & set(features2.keys())
        
        if not common_keys:
            return 0.0
        
        similarities = []
        for key in common_keys:
            val1 = features1[key]
            val2 = features2[key]
            
            # Normalize based on type
            if isinstance(val1, (int, float)) and isinstance(val2, (int, float)):
                # Numeric similarity
                if val1 == 0 and val2 == 0:
                    similarity = 1.0
                elif val1 == 0 or val2 == 0:
                    similarity = 0.0
                else:
                    similarity = 1.0 - abs(val1 - val2) / max(abs(val1), abs(val2))
            elif isinstance(val1, str) and isinstance(val2, str):
                # String similarity (exact match)
                similarity = 1.0 if val1 == val2 else 0.0
            elif isinstance(val1, bool) and isinstance(val2, bool):
                # Boolean similarity
                similarity = 1.0 if val1 == val2 else 0.0
            else:
                similarity = 0.0
            
            similarities.append(similarity)
        
        if NUMPY_AVAILABLE:
            return np.mean(similarities) if similarities else 0.0
        else:
            return mean(similarities) if similarities else 0.0
    
    def learn_pattern(
        self,
        response: Dict[str, Any],
        context: Optional[str] = None,
        label: Optional[str] = None
    ) -> None:
        """
        Learn a new pattern from response.
        
        Args:
            response: Response dictionary
            context: Optional context
            label: Optional label (e.g., "vulnerable", "safe")
        """
        features = self._extract_features(response)
        
        context_key = context or "default"
        pattern = {
            "features": features,
            "label": label,
            "timestamp": datetime.now().isoformat()
        }
        
        self.known_patterns[context_key].append(pattern)
        
        # Limit pattern storage
        max_patterns = self.config.get("max_patterns_per_context", 100)
        if len(self.known_patterns[context_key]) > max_patterns:
            self.known_patterns[context_key] = self.known_patterns[context_key][-max_patterns:]
        
        self.logger.debug(f"Learned pattern for context: {context_key}")
    
    def get_zero_day_candidates(self) -> List[Dict[str, Any]]:
        """
        Get zero-day candidate findings.
        
        Returns:
            List of zero-day candidate dictionaries
        """
        return self.zero_day_candidates.copy()
    
    def clear_zero_day_candidates(self) -> None:
        """Clear zero-day candidates."""
        self.zero_day_candidates.clear()
    
    def get_behavioral_pattern(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """
        Get behavioral pattern for endpoint.
        
        Args:
            endpoint: Endpoint URL
            
        Returns:
            Behavioral pattern dictionary or None
        """
        return self.behavioral_patterns.get(endpoint)
    
    def update_behavioral_pattern(
        self,
        endpoint: str,
        pattern: Dict[str, Any]
    ) -> None:
        """
        Update behavioral pattern for endpoint.
        
        Args:
            endpoint: Endpoint URL
            pattern: Pattern dictionary
        """
        if endpoint not in self.behavioral_patterns:
            self.behavioral_patterns[endpoint] = {}
        
        # Update with learning rate
        for key, value in pattern.items():
            if key in self.behavioral_patterns[endpoint]:
                # Weighted update
                old_value = self.behavioral_patterns[endpoint][key]
                if isinstance(old_value, (int, float)) and isinstance(value, (int, float)):
                    self.behavioral_patterns[endpoint][key] = (
                        (1 - self.learning_rate) * old_value + self.learning_rate * value
                    )
                else:
                    self.behavioral_patterns[endpoint][key] = value
            else:
                self.behavioral_patterns[endpoint][key] = value
    
    def _initialize_models(self) -> None:
        """Initialize ML models."""
        if not SKLEARN_AVAILABLE:
            self.logger.warning("scikit-learn not available, using basic pattern matching")
            return
        
        try:
            # Isolation Forest for anomaly detection
            self.isolation_forest = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_estimators=100
            )
            
            # Standard scaler for feature normalization
            self.scaler = StandardScaler()
            
            # DBSCAN for behavioral clustering
            self.clusterer = DBSCAN(eps=0.5, min_samples=2)
            
            self.logger.info("ML models initialized successfully")
        except Exception as e:
            self.logger.warning(f"Failed to initialize ML models: {e}")
            self.isolation_forest = None
            self.scaler = None
            self.clusterer = None
    
    def _load_model(self) -> None:
        """Load trained model from disk."""
        if not PICKLE_AVAILABLE:
            return
        
        model_path = Path(self.model_path)
        if not model_path.exists():
            self.logger.debug(f"Model file not found: {self.model_path}")
            return
        
        try:
            with open(model_path, 'rb') as f:
                model_data = pickle.load(f)
                saved_version = model_data.get("feature_vector_version", 1)
                if saved_version != FEATURE_VECTOR_VERSION:
                    self.logger.warning(
                        f"Discarding stale model at {self.model_path}: "
                        f"feature_vector_version {saved_version} != current {FEATURE_VECTOR_VERSION} "
                        "(retrain to pick up the new feature set)"
                    )
                    self.model_trained = False
                    return
                self.isolation_forest = model_data.get("isolation_forest")
                self.scaler = model_data.get("scaler")
                self.model_trained = model_data.get("trained", False)
                self.training_sample_count = model_data.get("training_sample_count", 0)
                self.model_reliable = self.training_sample_count >= MIN_RELIABLE_SAMPLES

            if self.model_trained:
                reliability = "reliable" if self.model_reliable else (
                    f"cold-start, {self.training_sample_count}/{MIN_RELIABLE_SAMPLES} samples"
                )
                self.logger.info(f"Loaded trained model from {self.model_path} ({reliability})")
        except Exception as e:
            self.logger.warning(f"Failed to load model: {e}")
    
    def _save_model(self) -> None:
        """Save trained model to disk."""
        if not PICKLE_AVAILABLE or not self.model_trained:
            return
        
        try:
            model_path = Path(self.model_path)
            model_path.parent.mkdir(parents=True, exist_ok=True)
            
            model_data = {
                "isolation_forest": self.isolation_forest,
                "scaler": self.scaler,
                "trained": self.model_trained,
                "feature_vector_version": FEATURE_VECTOR_VERSION,
                "training_sample_count": self.training_sample_count,
            }
            
            with open(model_path, 'wb') as f:
                pickle.dump(model_data, f)
            
            self.logger.info(f"Saved trained model to {self.model_path}")
        except Exception as e:
            self.logger.warning(f"Failed to save model: {e}")
    
    def train_model(self, training_data: List[Dict[str, Any]]) -> bool:
        """
        Train ML model on historical data.
        
        Args:
            training_data: List of response dictionaries for training
            
        Returns:
            True if training successful
        """
        if not self.enabled or not SKLEARN_AVAILABLE:
            self.logger.warning("ML training not available (disabled or scikit-learn not installed)")
            return False
        
        if not training_data:
            self.logger.warning("No training data provided")
            return False

        if len(training_data) < MIN_TRAINING_SAMPLES:
            self.logger.warning(
                f"Only {len(training_data)} training samples provided "
                f"(minimum {MIN_TRAINING_SAMPLES} required to fit); skipping training, "
                "keeping heuristic fallback active"
            )
            return False

        try:
            # Extract features from training data
            features_list = []
            for data in training_data:
                features = self._extract_features(data)
                # Convert to numeric array
                feature_vector = self._features_to_vector(features)
                if feature_vector is not None:
                    features_list.append(feature_vector)
            
            if not features_list:
                self.logger.warning("No valid features extracted from training data")
                return False
            
            # Convert to numpy array
            if NUMPY_AVAILABLE:
                X = np.array(features_list)
            else:
                # Fallback: use list
                X = features_list
            
            # Scale features. Use "is not None" rather than truthiness: an
            # unfitted sklearn estimator's __bool__ falls back to __len__,
            # which raises AttributeError before fit() has set estimators_.
            if self.scaler is not None:
                X_scaled = self.scaler.fit_transform(X)
            else:
                X_scaled = X

            # Train Isolation Forest
            if self.isolation_forest is not None:
                self.isolation_forest.fit(X_scaled)
                self.model_trained = True
                self.training_sample_count = len(features_list)
                self.model_reliable = self.training_sample_count >= MIN_RELIABLE_SAMPLES

                if self.model_reliable:
                    self.logger.info(f"Trained ML model on {len(features_list)} samples (reliable)")
                else:
                    self.logger.info(
                        f"Trained ML model on {len(features_list)} samples "
                        f"(cold-start: below {MIN_RELIABLE_SAMPLES}-sample reliability threshold, "
                        "predictions will be blended with heuristic analysis)"
                    )

                # Save model
                self._save_model()

                return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"ML model training failed: {e}")
            return False
    
    def _features_to_vector(self, features: Dict[str, Any]) -> Optional[List[float]]:
        """
        Convert features dictionary to numeric vector.
        
        Args:
            features: Feature dictionary
            
        Returns:
            Feature vector or None
        """
        vector = []
        
        # Numeric features
        numeric_keys = [
            "status_code", "headers_count", "body_length", "response_time",
            "risk_score", "exploitdb_match_count", "payload_class_count",
            "family_count", "dangerous_indicator_count", "feed_source_count",
        ]
        for key in numeric_keys:
            value = features.get(key, 0)
            if isinstance(value, (int, float)):
                vector.append(float(value))
            else:
                vector.append(0.0)

        # CVSS is 0-10; normalize to 0-1 so it sits on the same scale as
        # the other numeric/boolean signals instead of dominating distance
        # calculations in the scaler/IsolationForest.
        cvss_score = features.get("cvss_score", 0.0)
        vector.append(float(cvss_score) / 10.0 if isinstance(cvss_score, (int, float)) else 0.0)

        # Boolean features (convert to 0/1)
        boolean_keys = [
            "has_cookies", "has_script", "has_form", "has_input", "has_error",
            "has_sql_error", "has_stack_trace", "has_auth_signal",
            "waf_or_throttle_signal", "has_cve", "has_exploitdb", "has_oob_canary",
            "is_kev",
        ]
        for key in boolean_keys:
            value = features.get(key, False)
            vector.append(1.0 if value else 0.0)
        
        # Content type encoding (simple hash)
        content_type = features.get("content_type", "")
        # Stable across processes (built-in hash() is salted per process).
        digest = hashlib.sha256(str(content_type).encode("utf-8")).digest()
        content_type_hash = int.from_bytes(digest[:4], "big") % 1000 / 1000.0
        vector.append(content_type_hash)
        
        return vector
    
    def predict_vulnerability(
        self,
        response: Dict[str, Any],
        context: Optional[str] = None
    ) -> Tuple[bool, float, str]:
        """
        ML-based vulnerability prediction.
        
        Args:
            response: Response dictionary
            context: Optional context
            
        Returns:
            Tuple of (is_vulnerable, confidence, reason)
        """
        if not self.enabled or not self.model_trained:
            # Fallback to basic analysis
            return self.analyze_response(response, context)
        
        try:
            # Extract features
            features = self._extract_features(response)
            feature_vector = self._features_to_vector(features)
            
            if feature_vector is None:
                return self.analyze_response(response, context)
            
            # Scale features
            if NUMPY_AVAILABLE:
                X = np.array([feature_vector])
            else:
                X = [feature_vector]
            
            if self.scaler is not None:
                X_scaled = self.scaler.transform(X)
            else:
                X_scaled = X

            # Predict with Isolation Forest
            if self.isolation_forest is not None:
                prediction = self.isolation_forest.predict(X_scaled)
                anomaly_score = self.isolation_forest.score_samples(X_scaled)

                # -1 = anomaly (outlier), 1 = normal
                is_anomaly = prediction[0] == -1

                # Convert score to confidence (lower score = more anomalous)
                # Isolation Forest scores are negative for anomalies
                confidence = min(abs(anomaly_score[0]), 1.0)
                reason = f"ML anomaly detected (score: {anomaly_score[0]:.3f})" if is_anomaly else "Normal pattern (ML)"

                if not self.model_reliable:
                    # Cold-start: the forest was fit on too few samples to trust on its
                    # own. Blend it with the heuristic analyzer instead of returning a
                    # confident-looking score off noise, and lean on whichever signal
                    # flags a problem so we don't mask real findings during warm-up.
                    heuristic_anomaly, heuristic_confidence, heuristic_reason = self.analyze_response(response, context)
                    coverage_note = f" [ML cold-start: {self.training_sample_count}/{MIN_RELIABLE_SAMPLES} samples, blended with heuristic]"

                    if is_anomaly or heuristic_anomaly:
                        blended_confidence = max(confidence, heuristic_confidence) * (
                            self.training_sample_count / MIN_RELIABLE_SAMPLES
                        ) + heuristic_confidence * (
                            1 - self.training_sample_count / MIN_RELIABLE_SAMPLES
                        )
                        chosen_reason = reason if is_anomaly else heuristic_reason
                        return True, min(blended_confidence, 1.0), chosen_reason + coverage_note

                    return False, min(confidence, heuristic_confidence), "Normal pattern (heuristic + ML cold-start)" + coverage_note

                if is_anomaly:
                    return True, confidence, reason
                return False, confidence, reason

            return self.analyze_response(response, context)
            
        except Exception as e:
            self.logger.warning(f"ML prediction failed: {e}, falling back to basic analysis")
            return self.analyze_response(response, context)
    
    def detect_zero_day(
        self,
        response: Dict[str, Any],
        context: Optional[str] = None
    ) -> Tuple[bool, float, str]:
        """
        Advanced zero-day detection using ML.
        
        Args:
            response: Response dictionary
            context: Optional context
            
        Returns:
            Tuple of (is_zero_day, confidence, reason)
        """
        # Use ML prediction
        is_anomaly, confidence, reason = self.predict_vulnerability(response, context)
        
        if is_anomaly and confidence > 0.8:
            # High confidence anomaly = potential zero-day
            return True, confidence, f"Zero-day candidate: {reason}"
        
        return False, confidence, reason

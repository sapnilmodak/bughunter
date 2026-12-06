"""
ML Training Pipeline - Training pipeline for ML models

Provides data collection, feature extraction, model training, validation,
model versioning, and A/B testing.
"""

from typing import List, Dict, Any, Optional, Tuple
from pathlib import Path
from datetime import datetime
import json

try:
    import pickle
    PICKLE_AVAILABLE = True
except ImportError:
    PICKLE_AVAILABLE = False

from siorf.utils.logger import Logger
from .ml_pattern_recognizer import MLPatternRecognizer


class MLTrainingPipeline:
    """
    ML training pipeline for SIORF.
    
    Handles data collection, feature extraction, model training,
    validation, versioning, and A/B testing.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize training pipeline.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Data storage
        self.training_data_dir = Path(self.config.get("training_data_dir", "data/training"))
        self.models_dir = Path(self.config.get("models_dir", "models"))
        self.training_data_dir.mkdir(parents=True, exist_ok=True)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        
        # Training configuration
        self.train_test_split = self.config.get("train_test_split", 0.8)
        self.validation_split = self.config.get("validation_split", 0.2)
        self.min_training_samples = self.config.get("min_training_samples", 100)
    
    def collect_data(
        self,
        scan_results: List[Dict[str, Any]],
        findings: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Collect training data from scan results and findings.
        
        Args:
            scan_results: List of scan result dictionaries
            findings: List of finding dictionaries
            
        Returns:
            List of training data samples
        """
        training_data = []
        
        # Collect from scan results (normal responses)
        for result in scan_results:
            if "response" in result:
                training_data.append({
                    "response": result["response"],
                    "label": "normal",
                    "source": "scan_result",
                    "timestamp": datetime.now().isoformat()
                })
        
        # Collect from findings (vulnerable responses)
        for finding in findings:
            if "response" in finding or "evidence" in finding:
                response = finding.get("response") or finding.get("evidence", {}).get("response")
                if response:
                    training_data.append({
                        "response": response,
                        "label": "vulnerable",
                        "source": "finding",
                        "vulnerability_type": finding.get("type", "unknown"),
                        "timestamp": datetime.now().isoformat()
                    })
        
        self.logger.info(f"Collected {len(training_data)} training samples")
        
        # Save training data
        self._save_training_data(training_data)
        
        return training_data
    
    def _save_training_data(self, data: List[Dict[str, Any]]) -> None:
        """Save training data to disk."""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = self.training_data_dir / f"training_data_{timestamp}.json"
            
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2, default=str)
            
            self.logger.debug(f"Saved training data to {filename}")
        except Exception as e:
            self.logger.warning(f"Failed to save training data: {e}")
    
    def extract_features(self, training_data: List[Dict[str, Any]]) -> Tuple[List[List[float]], List[str]]:
        """
        Extract features from training data.
        
        Args:
            training_data: List of training data samples
            
        Returns:
            Tuple of (feature_vectors, labels)
        """
        recognizer = MLPatternRecognizer(config=self.config)
        
        feature_vectors = []
        labels = []
        
        for sample in training_data:
            response = sample.get("response", {})
            features = recognizer._extract_features(response)
            feature_vector = recognizer._features_to_vector(features)
            
            if feature_vector is not None:
                feature_vectors.append(feature_vector)
                labels.append(sample.get("label", "unknown"))
        
        self.logger.info(f"Extracted features from {len(feature_vectors)} samples")
        
        return feature_vectors, labels
    
    def train_model(
        self,
        training_data: List[Dict[str, Any]],
        model_version: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        """
        Train model and save with versioning.
        
        Args:
            training_data: Training data
            model_version: Optional model version (auto-generated if None)
            
        Returns:
            Tuple of (success, model_version)
        """
        # IsolationForest learns what "normal" looks like. Fitting it on
        # vulnerable (positive) samples would invert its meaning.
        normal_data = [
            sample for sample in training_data
            if isinstance(sample, dict) and sample.get("label") == "normal"
        ]
        if len(normal_data) < self.min_training_samples:
            self.logger.warning(
                f"Insufficient normal training data: {len(normal_data)} < {self.min_training_samples} "
                f"({len(training_data)} samples in total); no model trained"
            )
            return False, None
        
        try:
            # Initialize recognizer and force a fresh estimator for this training run.
            recognizer = MLPatternRecognizer(config=self.config)
            recognizer.model_trained = False
            if hasattr(recognizer, "_initialize_models"):
                recognizer._initialize_models()
            
            # Train recognizer on response objects; training_data keeps labels/source metadata.
            response_training_data = [
                sample.get("response", sample)
                for sample in normal_data
            ]
            success = recognizer.train_model(response_training_data)
            
            if not success:
                return False, None
            
            # Generate version if not provided
            if not model_version:
                model_version = datetime.now().strftime("%Y%m%d_%H%M%S")
            
            # Save model with version
            model_path = self.models_dir / f"ml_model_{model_version}.pkl"
            recognizer.model_path = str(model_path)
            recognizer._save_model()
            
            # Save model metadata
            metadata = {
                "version": model_version,
                "trained_at": datetime.now().isoformat(),
                "training_samples": len(normal_data),
                "model_type": "IsolationForest"
            }
            
            metadata_path = self.models_dir / f"ml_model_{model_version}_metadata.json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            self.logger.info(f"Trained and saved model version {model_version}")
            
            return True, model_version
            
        except Exception as e:
            self.logger.error(f"Model training failed: {e}")
            return False, None
    
    def validate_model(
        self,
        model_version: str,
        validation_data: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Validate model performance.
        
        Args:
            model_version: Model version to validate
            validation_data: Validation data
            
        Returns:
            Validation metrics dictionary
        """
        try:
            recognizer = MLPatternRecognizer(config=self.config)
            recognizer.model_path = str(self.models_dir / f"ml_model_{model_version}.pkl")
            recognizer._load_model()
            
            if not recognizer.model_trained:
                return {"error": "Model not trained"}
            
            # Validate on test data
            true_positives = 0
            false_positives = 0
            true_negatives = 0
            false_negatives = 0
            
            for sample in validation_data:
                response = sample.get("response", {})
                true_label = sample.get("label", "unknown")
                
                is_anomaly, confidence, _ = recognizer.predict_vulnerability(response)
                predicted_label = "vulnerable" if is_anomaly else "normal"
                
                if true_label == "vulnerable" and predicted_label == "vulnerable":
                    true_positives += 1
                elif true_label == "normal" and predicted_label == "vulnerable":
                    false_positives += 1
                elif true_label == "normal" and predicted_label == "normal":
                    true_negatives += 1
                elif true_label == "vulnerable" and predicted_label == "normal":
                    false_negatives += 1
            
            # Calculate metrics
            total = len(validation_data)
            accuracy = (true_positives + true_negatives) / total if total > 0 else 0.0
            precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
            recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0.0
            f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
            
            metrics = {
                "version": model_version,
                "accuracy": accuracy,
                "precision": precision,
                "recall": recall,
                "f1_score": f1_score,
                "true_positives": true_positives,
                "false_positives": false_positives,
                "true_negatives": true_negatives,
                "false_negatives": false_negatives,
                "total_samples": total
            }
            
            self.logger.info(f"Model validation: accuracy={accuracy:.3f}, f1={f1_score:.3f}")
            
            return metrics
            
        except Exception as e:
            self.logger.error(f"Model validation failed: {e}")
            return {"error": str(e)}
    
    def list_model_versions(self) -> List[Dict[str, Any]]:
        """
        List all model versions.
        
        Returns:
            List of model version dictionaries
        """
        versions = []
        
        for model_file in self.models_dir.glob("ml_model_*_metadata.json"):
            try:
                with open(model_file, 'r') as f:
                    metadata = json.load(f)
                    versions.append(metadata)
            except Exception as e:
                self.logger.debug(f"Failed to load metadata from {model_file}: {e}")
        
        # Sort by trained_at (newest first)
        versions.sort(key=lambda x: x.get("trained_at", ""), reverse=True)
        
        return versions
    
    def get_best_model_version(self) -> Optional[str]:
        """
        Get best model version based on validation metrics.
        
        Returns:
            Model version string or None
        """
        versions = self.list_model_versions()
        
        if not versions:
            return None
        
        # For now, return most recent (can be enhanced with metric comparison)
        return versions[0].get("version")


import asyncio
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict
from pathlib import Path
import json
from loguru import logger

try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
    from sklearn.preprocessing import StandardScaler, RobustScaler
    from sklearn.cluster import DBSCAN
    from sklearn.svm import OneClassSVM
    from sklearn.neighbors import LocalOutlierFactor
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("scikit-learn not available. ML-based detection will be limited.")

try:
    import tensorflow as tf
    from tensorflow import keras
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False
    logger.warning("TensorFlow not available. Deep learning detection will be limited.")


@dataclass
class AnomalyDetection:
    """Result of anomaly detection."""
    detection_id: str
    detection_type: str  # network, behavior, email, endpoint
    entity_type: str  # ip, user, endpoint, email
    entity_id: str
    anomaly_score: float
    is_anomaly: bool
    features: Dict[str, float]
    baseline_comparison: Dict[str, Any]
    ai_explanation: str
    confidence: float
    detected_at: datetime = field(default_factory=datetime.utcnow)
    mitre_mapping: Optional[List[str]] = None


@dataclass
class BehaviorProfile:
    """User or entity behavior profile."""
    entity_id: str
    entity_type: str
    created_at: datetime
    updated_at: datetime
    login_times: List[int] = field(default_factory=list)  # hour of day
    login_locations: List[str] = field(default_factory=list)
    typical_actions: Dict[str, int] = field(default_factory=dict)
    access_patterns: Dict[str, int] = field(default_factory=dict)
    data_volume_history: List[float] = field(default_factory=list)
    anomaly_count: int = 0


class AIAnomalyDetector:
    """AI-powered anomaly detection for cybersecurity with ensemble methods."""

    def __init__(self, model_dir: str = "data/models"):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)

        self.network_model: Optional[Any] = None
        self.behavior_model: Optional[Any] = None
        self.email_model: Optional[Any] = None
        self.ensemble_model: Optional[Any] = None
        self.autoencoder: Optional[Any] = None

        self.scaler = StandardScaler() if SKLEARN_AVAILABLE else None
        self.robust_scaler = RobustScaler() if SKLEARN_AVAILABLE else None

        self.behavior_profiles: Dict[str, BehaviorProfile] = {}
        self.network_baseline: Dict[str, List[float]] = defaultdict(list)
        self.detection_history: List[AnomalyDetection] = []

        # Adaptive thresholds
        self.adaptive_thresholds: Dict[str, float] = {
            'network': 0.5,
            'behavior': 0.5,
            'email': 0.5
        }
        self.threshold_history: Dict[str, List[float]] = defaultdict(list)

        self._detection_counter = 0

        self.network_features = [
            'packets_per_second', 'bytes_per_second', 'unique_destinations',
            'unique_ports', 'tcp_ratio', 'udp_ratio', 'avg_packet_size',
            'port_entropy', 'destination_entropy', 'connection_duration',
            'syn_ratio', 'fin_ratio', 'rst_ratio', 'icmp_ratio'
        ]

        self.behavior_features = [
            'login_hour', 'login_day', 'session_duration', 'actions_per_minute',
            'unique_resources', 'data_accessed', 'failed_attempts',
            'location_changes', 'privilege_escalations', 'file_downloads',
            'api_calls', 'admin_actions'
        ]

        # MITRE ATT&CK Technique Database (expanded)
        self.mitre_techniques = {
            'network': {
                'port_scan': ['T1046 - Network Service Discovery'],
                'host_discovery': ['T1018 - Remote System Discovery', 'T1016 - System Network Configuration Discovery'],
                'data_exfil': ['T1048 - Exfiltration Over Alternative Protocol', 'T1041 - Exfiltration Over C2 Channel'],
                'lateral_movement': ['T1021 - Remote Services', 'T1570 - Lateral Tool Transfer'],
                'c2_communication': ['T1071 - Application Layer Protocol', 'T1095 - Non-Application Layer Protocol'],
                'dns_tunneling': ['T1071.004 - DNS', 'T1568 - Dynamic Resolution'],
            },
            'behavior': {
                'brute_force': ['T1110 - Brute Force', 'T1110.001 - Password Guessing', 'T1110.003 - Password Spraying'],
                'privilege_escalation': ['T1068 - Exploitation for Privilege Escalation', 'T1078 - Valid Accounts'],
                'credential_access': ['T1003 - OS Credential Dumping', 'T1555 - Credentials from Password Stores'],
                'defense_evasion': ['T1562 - Impair Defenses', 'T1070 - Indicator Removal'],
                'collection': ['T1005 - Data from Local System', 'T1039 - Data from Network Shared Drive'],
            },
            'endpoint': {
                'persistence': ['T1547 - Boot or Logon Autostart Execution', 'T1053 - Scheduled Task/Job'],
                'execution': ['T1059 - Command and Scripting Interpreter', 'T1106 - Native API'],
                'discovery': ['T1082 - System Information Discovery', 'T1083 - File and Directory Discovery'],
            }
        }

    async def initialize(self):
        """Initialize models and load saved state."""
        await self._load_models()
        await self._load_profiles()

    async def _load_models(self):
        """Load pre-trained models if available."""
        if not SKLEARN_AVAILABLE:
            return

        network_model_path = self.model_dir / "network_anomaly.joblib"
        if network_model_path.exists():
            try:
                self.network_model = joblib.load(network_model_path)
                logger.info("Loaded network anomaly model")
            except Exception as e:
                logger.error(f"Error loading network model: {e}")

        behavior_model_path = self.model_dir / "behavior_anomaly.joblib"
        if behavior_model_path.exists():
            try:
                self.behavior_model = joblib.load(behavior_model_path)
                logger.info("Loaded behavior anomaly model")
            except Exception as e:
                logger.error(f"Error loading behavior model: {e}")

    async def _load_profiles(self):
        """Load behavior profiles from disk."""
        profiles_path = self.model_dir / "behavior_profiles.json"

        if profiles_path.exists():
            try:
                with open(profiles_path, 'r') as f:
                    data = json.load(f)

                for entity_id, profile_data in data.items():
                    self.behavior_profiles[entity_id] = BehaviorProfile(
                        entity_id=entity_id,
                        entity_type=profile_data.get('entity_type', 'user'),
                        created_at=datetime.fromisoformat(profile_data['created_at']),
                        updated_at=datetime.fromisoformat(profile_data['updated_at']),
                        login_times=profile_data.get('login_times', []),
                        login_locations=profile_data.get('login_locations', []),
                        typical_actions=profile_data.get('typical_actions', {}),
                        access_patterns=profile_data.get('access_patterns', {}),
                        data_volume_history=profile_data.get('data_volume_history', [])
                    )

                logger.info(f"Loaded {len(self.behavior_profiles)} behavior profiles")
            except Exception as e:
                logger.error(f"Error loading profiles: {e}")

    async def save_models(self):
        """Save trained models to disk."""
        if not SKLEARN_AVAILABLE:
            return

        if self.network_model:
            joblib.dump(self.network_model, self.model_dir / "network_anomaly.joblib")

        if self.behavior_model:
            joblib.dump(self.behavior_model, self.model_dir / "behavior_anomaly.joblib")

        profiles_data = {}
        for entity_id, profile in self.behavior_profiles.items():
            profiles_data[entity_id] = {
                'entity_type': profile.entity_type,
                'created_at': profile.created_at.isoformat(),
                'updated_at': profile.updated_at.isoformat(),
                'login_times': profile.login_times[-1000:],
                'login_locations': profile.login_locations[-100:],
                'typical_actions': profile.typical_actions,
                'access_patterns': profile.access_patterns,
                'data_volume_history': profile.data_volume_history[-1000:]
            }

        with open(self.model_dir / "behavior_profiles.json", 'w') as f:
            json.dump(profiles_data, f)

        logger.info("Saved AI models and profiles")

    def _generate_detection_id(self) -> str:
        """Generate unique detection ID."""
        self._detection_counter += 1
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        return f"ANM-{timestamp}-{self._detection_counter:06d}"

    async def train_network_model(self, training_data: List[Dict]) -> bool:
        """Train the network anomaly detection model."""
        if not SKLEARN_AVAILABLE or len(training_data) < 100:
            logger.warning("Insufficient data or sklearn not available for training")
            return False

        try:
            features = []
            for sample in training_data:
                feature_vector = [
                    sample.get('packets_per_second', 0),
                    sample.get('bytes_per_second', 0),
                    sample.get('unique_destinations', 0),
                    sample.get('unique_ports', 0),
                    sample.get('tcp_ratio', 0),
                    sample.get('udp_ratio', 0),
                    sample.get('avg_packet_size', 0),
                    sample.get('port_entropy', 0),
                    sample.get('destination_entropy', 0),
                    sample.get('connection_duration', 0)
                ]
                features.append(feature_vector)

            X = np.array(features)
            X_scaled = self.scaler.fit_transform(X)

            self.network_model = IsolationForest(
                n_estimators=100,
                contamination=0.05,
                random_state=42,
                n_jobs=-1
            )
            self.network_model.fit(X_scaled)

            await self.save_models()
            logger.info(f"Trained network model on {len(training_data)} samples")
            return True

        except Exception as e:
            logger.error(f"Error training network model: {e}")
            return False

    async def train_behavior_model(self, training_data: List[Dict]) -> bool:
        """Train the behavior anomaly detection model."""
        if not SKLEARN_AVAILABLE or len(training_data) < 100:
            return False

        try:
            features = []
            for sample in training_data:
                feature_vector = [
                    sample.get('login_hour', 12),
                    sample.get('login_day', 3),
                    sample.get('session_duration', 0),
                    sample.get('actions_per_minute', 0),
                    sample.get('unique_resources', 0),
                    sample.get('data_accessed', 0),
                    sample.get('failed_attempts', 0),
                    sample.get('location_changes', 0),
                    sample.get('privilege_escalations', 0)
                ]
                features.append(feature_vector)

            X = np.array(features)

            self.behavior_model = IsolationForest(
                n_estimators=100,
                contamination=0.05,
                random_state=42
            )
            self.behavior_model.fit(X)

            await self.save_models()
            logger.info(f"Trained behavior model on {len(training_data)} samples")
            return True

        except Exception as e:
            logger.error(f"Error training behavior model: {e}")
            return False

    async def detect_network_anomaly(
        self,
        network_features: Dict[str, float]
    ) -> Optional[AnomalyDetection]:
        """Detect anomalies in network traffic."""
        feature_vector = [
            network_features.get('packets_per_second', 0),
            network_features.get('bytes_per_second', 0),
            network_features.get('unique_destinations', 0),
            network_features.get('unique_ports', 0),
            network_features.get('tcp_ratio', 0.5),
            network_features.get('udp_ratio', 0.5),
            network_features.get('avg_packet_size', 0),
            network_features.get('port_entropy', 0),
            network_features.get('destination_entropy', 0),
            network_features.get('connection_duration', 0)
        ]

        anomaly_score = 0.0
        is_anomaly = False
        explanation = ""

        if SKLEARN_AVAILABLE and self.network_model:
            try:
                X = np.array([feature_vector])
                X_scaled = self.scaler.transform(X)

                score = -self.network_model.decision_function(X_scaled)[0]
                prediction = self.network_model.predict(X_scaled)[0]

                anomaly_score = (score + 0.5) / 1.0
                anomaly_score = max(0, min(1, anomaly_score))
                is_anomaly = prediction == -1

            except Exception as e:
                logger.error(f"Error in ML prediction: {e}")

        baseline_comparison = self._compare_to_baseline(
            network_features,
            'network'
        )

        if baseline_comparison.get('significant_deviations', []):
            anomaly_score = max(anomaly_score, 0.6)
            is_anomaly = True

        if is_anomaly:
            explanation = self._generate_network_explanation(
                network_features,
                baseline_comparison
            )

            mitre_mapping = self._map_to_mitre(network_features, 'network')

            detection = AnomalyDetection(
                detection_id=self._generate_detection_id(),
                detection_type="network",
                entity_type="ip",
                entity_id=network_features.get('source_ip', 'unknown'),
                anomaly_score=anomaly_score,
                is_anomaly=is_anomaly,
                features=network_features,
                baseline_comparison=baseline_comparison,
                ai_explanation=explanation,
                confidence=min(anomaly_score + 0.2, 1.0),
                mitre_mapping=mitre_mapping
            )

            self.detection_history.append(detection)
            return detection

        return None

    async def detect_behavior_anomaly(
        self,
        user_id: str,
        behavior_data: Dict[str, Any]
    ) -> Optional[AnomalyDetection]:
        """Detect anomalies in user behavior."""
        if user_id not in self.behavior_profiles:
            self.behavior_profiles[user_id] = BehaviorProfile(
                entity_id=user_id,
                entity_type="user",
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow()
            )

        profile = self.behavior_profiles[user_id]

        feature_vector = [
            behavior_data.get('login_hour', datetime.utcnow().hour),
            behavior_data.get('login_day', datetime.utcnow().weekday()),
            behavior_data.get('session_duration', 0),
            behavior_data.get('actions_per_minute', 0),
            behavior_data.get('unique_resources', 0),
            behavior_data.get('data_accessed', 0),
            behavior_data.get('failed_attempts', 0),
            behavior_data.get('location_changes', 0),
            behavior_data.get('privilege_escalations', 0)
        ]

        anomaly_score = 0.0
        is_anomaly = False
        anomalies_found = []

        login_hour = behavior_data.get('login_hour', datetime.utcnow().hour)
        if profile.login_times:
            avg_hour = sum(profile.login_times) / len(profile.login_times)
            hour_diff = abs(login_hour - avg_hour)
            if hour_diff > 6:
                anomaly_score += 0.3
                anomalies_found.append(f"Unusual login time: {login_hour}:00 (typical: {int(avg_hour)}:00)")

        login_location = behavior_data.get('location', '')
        if login_location and profile.login_locations:
            if login_location not in profile.login_locations:
                anomaly_score += 0.4
                anomalies_found.append(f"New login location: {login_location}")

        failed_attempts = behavior_data.get('failed_attempts', 0)
        if failed_attempts > 3:
            anomaly_score += 0.3
            anomalies_found.append(f"Multiple failed attempts: {failed_attempts}")

        priv_escalations = behavior_data.get('privilege_escalations', 0)
        if priv_escalations > 0:
            anomaly_score += 0.5
            anomalies_found.append(f"Privilege escalation attempts: {priv_escalations}")

        if SKLEARN_AVAILABLE and self.behavior_model:
            try:
                X = np.array([feature_vector])
                ml_score = -self.behavior_model.decision_function(X)[0]
                ml_score = (ml_score + 0.5) / 1.0
                anomaly_score = max(anomaly_score, ml_score)

                if self.behavior_model.predict(X)[0] == -1:
                    is_anomaly = True
            except Exception:
                pass

        is_anomaly = is_anomaly or anomaly_score > 0.5
        anomaly_score = min(anomaly_score, 1.0)

        self._update_behavior_profile(profile, behavior_data)

        if is_anomaly:
            explanation = self._generate_behavior_explanation(
                user_id,
                behavior_data,
                anomalies_found,
                profile
            )

            detection = AnomalyDetection(
                detection_id=self._generate_detection_id(),
                detection_type="behavior",
                entity_type="user",
                entity_id=user_id,
                anomaly_score=anomaly_score,
                is_anomaly=is_anomaly,
                features=behavior_data,
                baseline_comparison={"anomalies": anomalies_found},
                ai_explanation=explanation,
                confidence=min(anomaly_score + 0.1, 1.0),
                mitre_mapping=self._map_to_mitre(behavior_data, 'behavior')
            )

            self.detection_history.append(detection)
            profile.anomaly_count += 1
            return detection

        return None

    def _update_behavior_profile(
        self,
        profile: BehaviorProfile,
        behavior_data: Dict
    ):
        """Update user behavior profile with new data."""
        profile.updated_at = datetime.utcnow()

        login_hour = behavior_data.get('login_hour')
        if login_hour is not None:
            profile.login_times.append(login_hour)
            if len(profile.login_times) > 1000:
                profile.login_times = profile.login_times[-1000:]

        location = behavior_data.get('location')
        if location and location not in profile.login_locations:
            profile.login_locations.append(location)
            if len(profile.login_locations) > 100:
                profile.login_locations = profile.login_locations[-100:]

        for action, count in behavior_data.get('actions', {}).items():
            profile.typical_actions[action] = profile.typical_actions.get(action, 0) + count

        data_accessed = behavior_data.get('data_accessed', 0)
        if data_accessed > 0:
            profile.data_volume_history.append(data_accessed)
            if len(profile.data_volume_history) > 1000:
                profile.data_volume_history = profile.data_volume_history[-1000:]

    def _compare_to_baseline(
        self,
        features: Dict[str, float],
        feature_type: str
    ) -> Dict:
        """Compare features to established baseline."""
        comparison = {
            "significant_deviations": [],
            "within_normal": [],
            "baseline_stats": {}
        }

        baseline = self.network_baseline if feature_type == 'network' else {}

        for feature_name, value in features.items():
            if feature_name in baseline and len(baseline[feature_name]) > 10:
                values = baseline[feature_name]
                mean = sum(values) / len(values)
                variance = sum((x - mean) ** 2 for x in values) / len(values)
                std = variance ** 0.5

                if std > 0:
                    z_score = abs(value - mean) / std

                    comparison["baseline_stats"][feature_name] = {
                        "mean": mean,
                        "std": std,
                        "z_score": z_score,
                        "current": value
                    }

                    if z_score > 3:
                        comparison["significant_deviations"].append({
                            "feature": feature_name,
                            "value": value,
                            "expected": mean,
                            "z_score": z_score
                        })
                    else:
                        comparison["within_normal"].append(feature_name)

        return comparison

    def _generate_network_explanation(
        self,
        features: Dict,
        baseline_comparison: Dict
    ) -> str:
        """Generate human-readable explanation for network anomaly."""
        explanations = []

        for deviation in baseline_comparison.get('significant_deviations', []):
            feature = deviation['feature']
            value = deviation['value']
            expected = deviation['expected']

            if 'packets' in feature or 'bytes' in feature:
                change = "higher" if value > expected else "lower"
                explanations.append(
                    f"{feature} is significantly {change} than normal "
                    f"({value:.2f} vs expected {expected:.2f})"
                )

        if features.get('unique_ports', 0) > 50:
            explanations.append(
                f"High number of unique ports accessed ({features['unique_ports']}), "
                "possible port scanning activity"
            )

        if features.get('unique_destinations', 0) > 100:
            explanations.append(
                f"Unusually high number of destination IPs ({features['unique_destinations']}), "
                "possible reconnaissance or lateral movement"
            )

        return "; ".join(explanations) if explanations else "Anomalous network pattern detected"

    def _generate_behavior_explanation(
        self,
        user_id: str,
        behavior_data: Dict,
        anomalies: List[str],
        profile: BehaviorProfile
    ) -> str:
        """Generate human-readable explanation for behavior anomaly."""
        explanation_parts = [f"User {user_id} exhibited unusual behavior:"]
        explanation_parts.extend(anomalies)

        if profile.anomaly_count > 5:
            explanation_parts.append(
                f"This user has {profile.anomaly_count} previous anomalies recorded"
            )

        return " | ".join(explanation_parts)

    def _map_to_mitre(
        self,
        features: Dict,
        detection_type: str
    ) -> List[str]:
        """Map detection to MITRE ATT&CK techniques."""
        mitre_techniques = []

        if detection_type == 'network':
            if features.get('unique_ports', 0) > 50:
                mitre_techniques.append("T1046 - Network Service Scanning")

            if features.get('unique_destinations', 0) > 100:
                mitre_techniques.append("T1018 - Remote System Discovery")

            if features.get('bytes_per_second', 0) > 10000000:
                mitre_techniques.append("T1048 - Exfiltration Over Alternative Protocol")

        elif detection_type == 'behavior':
            if features.get('privilege_escalations', 0) > 0:
                mitre_techniques.append("T1078 - Valid Accounts")
                mitre_techniques.append("T1068 - Exploitation for Privilege Escalation")

            if features.get('failed_attempts', 0) > 5:
                mitre_techniques.append("T1110 - Brute Force")

            if features.get('location_changes', 0) > 2:
                mitre_techniques.append("T1078.004 - Cloud Accounts")

        return mitre_techniques

    async def get_threat_summary(self, hours: int = 24) -> Dict:
        """Get summary of detected threats."""
        cutoff = datetime.utcnow() - timedelta(hours=hours)

        recent_detections = [
            d for d in self.detection_history
            if d.detected_at >= cutoff
        ]

        summary = {
            "time_period_hours": hours,
            "total_detections": len(recent_detections),
            "by_type": defaultdict(int),
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "top_entities": defaultdict(int),
            "mitre_techniques": defaultdict(int),
            "recent_critical": []
        }

        for detection in recent_detections:
            summary["by_type"][detection.detection_type] += 1

            if detection.anomaly_score >= 0.8:
                summary["by_severity"]["critical"] += 1
                summary["recent_critical"].append({
                    "id": detection.detection_id,
                    "type": detection.detection_type,
                    "entity": detection.entity_id,
                    "score": detection.anomaly_score,
                    "time": detection.detected_at.isoformat()
                })
            elif detection.anomaly_score >= 0.6:
                summary["by_severity"]["high"] += 1
            elif detection.anomaly_score >= 0.4:
                summary["by_severity"]["medium"] += 1
            else:
                summary["by_severity"]["low"] += 1

            summary["top_entities"][detection.entity_id] += 1

            if detection.mitre_mapping:
                for technique in detection.mitre_mapping:
                    summary["mitre_techniques"][technique] += 1

        summary["by_type"] = dict(summary["by_type"])
        summary["top_entities"] = dict(
            sorted(summary["top_entities"].items(), key=lambda x: x[1], reverse=True)[:10]
        )
        summary["mitre_techniques"] = dict(summary["mitre_techniques"])

        return summary

    def update_network_baseline(self, features: Dict[str, float]):
        """Update network traffic baseline."""
        for feature_name, value in features.items():
            self.network_baseline[feature_name].append(value)

            if len(self.network_baseline[feature_name]) > 10000:
                self.network_baseline[feature_name] = \
                    self.network_baseline[feature_name][-10000:]

    async def train_ensemble_model(self, training_data: List[Dict], labels: List[int]) -> bool:
        """Train an ensemble model combining multiple anomaly detection algorithms."""
        if not SKLEARN_AVAILABLE or len(training_data) < 100:
            logger.warning("Insufficient data or sklearn not available for ensemble training")
            return False

        try:
            features = self._extract_features_from_data(training_data)
            X = np.array(features)
            y = np.array(labels)

            X_scaled = self.scaler.fit_transform(X)

            # Create ensemble of different classifiers
            isolation_forest = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
            one_class_svm = OneClassSVM(kernel='rbf', nu=0.05)

            # Fit individual models
            isolation_forest.fit(X_scaled)

            # For ensemble voting, we need supervised classifiers
            rf_classifier = RandomForestClassifier(n_estimators=100, random_state=42)
            gb_classifier = GradientBoostingClassifier(n_estimators=100, random_state=42)

            # Create voting ensemble
            self.ensemble_model = VotingClassifier(
                estimators=[
                    ('rf', rf_classifier),
                    ('gb', gb_classifier)
                ],
                voting='soft'
            )
            self.ensemble_model.fit(X_scaled, y)

            # Save the ensemble model
            joblib.dump(self.ensemble_model, self.model_dir / "ensemble_model.joblib")
            logger.info(f"Trained ensemble model on {len(training_data)} samples")
            return True

        except Exception as e:
            logger.error(f"Error training ensemble model: {e}")
            return False

    def _extract_features_from_data(self, data: List[Dict]) -> List[List[float]]:
        """Extract feature vectors from training data."""
        features = []
        for sample in data:
            feature_vector = []
            for feature_name in self.network_features:
                feature_vector.append(sample.get(feature_name, 0))
            features.append(feature_vector)
        return features

    async def detect_with_ensemble(self, features: Dict[str, float]) -> Optional[AnomalyDetection]:
        """Detect anomalies using ensemble of models."""
        if not SKLEARN_AVAILABLE:
            return None

        feature_vector = [features.get(f, 0) for f in self.network_features]
        scores = []
        predictions = []

        # Get prediction from Isolation Forest
        if self.network_model:
            try:
                X = np.array([feature_vector])
                X_scaled = self.scaler.transform(X)
                iso_score = -self.network_model.decision_function(X_scaled)[0]
                iso_pred = self.network_model.predict(X_scaled)[0]
                scores.append((iso_score + 0.5) / 1.0)
                predictions.append(1 if iso_pred == -1 else 0)
            except Exception:
                pass

        # Get prediction from ensemble
        if self.ensemble_model:
            try:
                X = np.array([feature_vector])
                X_scaled = self.scaler.transform(X)
                ensemble_proba = self.ensemble_model.predict_proba(X_scaled)[0]
                scores.append(ensemble_proba[1] if len(ensemble_proba) > 1 else ensemble_proba[0])
                predictions.append(self.ensemble_model.predict(X_scaled)[0])
            except Exception:
                pass

        if not scores:
            return None

        # Combine scores using weighted average
        final_score = sum(scores) / len(scores)
        is_anomaly = sum(predictions) > len(predictions) / 2 or final_score > self.adaptive_thresholds['network']

        if is_anomaly:
            detection = AnomalyDetection(
                detection_id=self._generate_detection_id(),
                detection_type="ensemble",
                entity_type="ip",
                entity_id=features.get('source_ip', 'unknown'),
                anomaly_score=final_score,
                is_anomaly=True,
                features=features,
                baseline_comparison=self._compare_to_baseline(features, 'network'),
                ai_explanation=self._generate_ensemble_explanation(features, scores, predictions),
                confidence=min(final_score + 0.1, 1.0),
                mitre_mapping=self._map_to_mitre_enhanced(features, 'network')
            )
            self.detection_history.append(detection)
            self._update_adaptive_threshold('network', final_score, is_anomaly)
            return detection

        return None

    def _generate_ensemble_explanation(
        self,
        features: Dict,
        scores: List[float],
        predictions: List[int]
    ) -> str:
        """Generate explanation for ensemble detection."""
        explanations = []
        explanations.append(f"Ensemble detection with {len(scores)} models")
        explanations.append(f"Average anomaly score: {sum(scores)/len(scores):.3f}")
        explanations.append(f"Models flagging anomaly: {sum(predictions)}/{len(predictions)}")

        # Feature-specific insights
        if features.get('unique_ports', 0) > 50:
            explanations.append("High port diversity suggests port scanning")
        if features.get('bytes_per_second', 0) > 10000000:
            explanations.append("High data transfer rate detected")
        if features.get('unique_destinations', 0) > 100:
            explanations.append("Unusual number of destination IPs")

        return " | ".join(explanations)

    def _update_adaptive_threshold(self, detection_type: str, score: float, was_anomaly: bool):
        """Update adaptive thresholds based on detection history."""
        self.threshold_history[detection_type].append(score)

        # Keep last 1000 scores
        if len(self.threshold_history[detection_type]) > 1000:
            self.threshold_history[detection_type] = self.threshold_history[detection_type][-1000:]

        # Calculate new threshold using percentile
        if len(self.threshold_history[detection_type]) >= 100:
            scores = sorted(self.threshold_history[detection_type])
            # Use 95th percentile as threshold
            idx = int(len(scores) * 0.95)
            new_threshold = scores[idx]
            # Smooth transition
            self.adaptive_thresholds[detection_type] = (
                0.9 * self.adaptive_thresholds[detection_type] + 0.1 * new_threshold
            )

    def _map_to_mitre_enhanced(self, features: Dict, detection_type: str) -> List[str]:
        """Enhanced MITRE ATT&CK mapping with more techniques."""
        techniques = []

        if detection_type == 'network':
            # Port scanning detection
            if features.get('unique_ports', 0) > 50:
                techniques.extend(self.mitre_techniques['network']['port_scan'])

            # Host discovery
            if features.get('unique_destinations', 0) > 100:
                techniques.extend(self.mitre_techniques['network']['host_discovery'])

            # Data exfiltration indicators
            if features.get('bytes_per_second', 0) > 10000000:
                techniques.extend(self.mitre_techniques['network']['data_exfil'])

            # Lateral movement
            if features.get('unique_destinations', 0) > 20 and features.get('tcp_ratio', 0) > 0.8:
                techniques.extend(self.mitre_techniques['network']['lateral_movement'])

            # C2 communication patterns
            if features.get('connection_duration', 0) > 3600 and features.get('packets_per_second', 0) < 1:
                techniques.extend(self.mitre_techniques['network']['c2_communication'])

            # DNS tunneling
            if features.get('udp_ratio', 0) > 0.7 and features.get('port_entropy', 0) < 0.1:
                techniques.extend(self.mitre_techniques['network']['dns_tunneling'])

        elif detection_type == 'behavior':
            # Brute force
            if features.get('failed_attempts', 0) > 5:
                techniques.extend(self.mitre_techniques['behavior']['brute_force'])

            # Privilege escalation
            if features.get('privilege_escalations', 0) > 0:
                techniques.extend(self.mitre_techniques['behavior']['privilege_escalation'])

            # Credential access
            if features.get('admin_actions', 0) > 10:
                techniques.extend(self.mitre_techniques['behavior']['credential_access'])

            # Data collection
            if features.get('data_accessed', 0) > 1000000000:  # 1GB
                techniques.extend(self.mitre_techniques['behavior']['collection'])

        return list(set(techniques))[:10]  # Deduplicate and limit

    async def build_autoencoder(self, input_dim: int = 14) -> bool:
        """Build a deep learning autoencoder for anomaly detection."""
        if not TF_AVAILABLE:
            logger.warning("TensorFlow not available for autoencoder")
            return False

        try:
            # Encoder
            input_layer = keras.layers.Input(shape=(input_dim,))
            encoded = keras.layers.Dense(32, activation='relu')(input_layer)
            encoded = keras.layers.Dropout(0.2)(encoded)
            encoded = keras.layers.Dense(16, activation='relu')(encoded)
            encoded = keras.layers.Dense(8, activation='relu')(encoded)

            # Decoder
            decoded = keras.layers.Dense(16, activation='relu')(encoded)
            decoded = keras.layers.Dense(32, activation='relu')(decoded)
            decoded = keras.layers.Dense(input_dim, activation='sigmoid')(decoded)

            self.autoencoder = keras.Model(input_layer, decoded)
            self.autoencoder.compile(optimizer='adam', loss='mse')

            logger.info("Built autoencoder model")
            return True

        except Exception as e:
            logger.error(f"Error building autoencoder: {e}")
            return False

    async def train_autoencoder(self, training_data: List[Dict], epochs: int = 50) -> bool:
        """Train the autoencoder on normal traffic data."""
        if not TF_AVAILABLE or self.autoencoder is None:
            return False

        try:
            features = self._extract_features_from_data(training_data)
            X = np.array(features)
            X_scaled = self.scaler.fit_transform(X)

            self.autoencoder.fit(
                X_scaled, X_scaled,
                epochs=epochs,
                batch_size=32,
                shuffle=True,
                validation_split=0.1,
                verbose=0
            )

            # Save model
            self.autoencoder.save(self.model_dir / "autoencoder.h5")
            logger.info(f"Trained autoencoder on {len(training_data)} samples")
            return True

        except Exception as e:
            logger.error(f"Error training autoencoder: {e}")
            return False

    async def detect_with_autoencoder(self, features: Dict[str, float]) -> Optional[AnomalyDetection]:
        """Detect anomalies using autoencoder reconstruction error."""
        if not TF_AVAILABLE or self.autoencoder is None:
            return None

        try:
            feature_vector = [features.get(f, 0) for f in self.network_features]
            X = np.array([feature_vector])
            X_scaled = self.scaler.transform(X)

            # Get reconstruction
            reconstructed = self.autoencoder.predict(X_scaled, verbose=0)

            # Calculate reconstruction error (MSE)
            mse = np.mean(np.power(X_scaled - reconstructed, 2))

            # Normalize score (using empirical thresholds)
            anomaly_score = min(mse / 0.5, 1.0)  # 0.5 is approximate normal threshold

            if anomaly_score > self.adaptive_thresholds['network']:
                detection = AnomalyDetection(
                    detection_id=self._generate_detection_id(),
                    detection_type="autoencoder",
                    entity_type="ip",
                    entity_id=features.get('source_ip', 'unknown'),
                    anomaly_score=anomaly_score,
                    is_anomaly=True,
                    features=features,
                    baseline_comparison={'reconstruction_error': float(mse)},
                    ai_explanation=f"Autoencoder reconstruction error: {mse:.4f} exceeds threshold",
                    confidence=min(anomaly_score, 1.0),
                    mitre_mapping=self._map_to_mitre_enhanced(features, 'network')
                )
                self.detection_history.append(detection)
                return detection

        except Exception as e:
            logger.error(f"Autoencoder detection error: {e}")

        return None

    def get_adaptive_thresholds(self) -> Dict[str, float]:
        """Get current adaptive thresholds."""
        return self.adaptive_thresholds.copy()

    def set_adaptive_threshold(self, detection_type: str, threshold: float):
        """Manually set an adaptive threshold."""
        if detection_type in self.adaptive_thresholds:
            self.adaptive_thresholds[detection_type] = max(0.0, min(1.0, threshold))

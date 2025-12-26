import asyncio
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict
from loguru import logger

try:
    from sklearn.ensemble import GradientBoostingClassifier, RandomForestRegressor, IsolationForest
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split
    from sklearn.linear_model import LinearRegression
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import scipy.stats as stats
    SCIPY_AVAILABLE = True
except ImportError:
    SCIPY_AVAILABLE = False


@dataclass
class ThreatPrediction:
    """A predicted threat or security event."""
    prediction_id: str
    prediction_type: str
    target_entity: str
    threat_category: str
    probability: float
    predicted_timeframe: str
    risk_factors: List[str]
    recommended_actions: List[str]
    confidence: float
    created_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class TrendAnalysis:
    """Security trend analysis."""
    metric_name: str
    current_value: float
    trend_direction: str  # increasing, decreasing, stable
    change_rate: float
    forecast_7d: float
    forecast_30d: float
    anomaly_probability: float
    confidence_interval: Tuple[float, float] = (0.0, 0.0)
    seasonal_pattern: Optional[str] = None


@dataclass
class TimeSeriesForecast:
    """Time series forecast result."""
    metric_name: str
    forecast_values: List[float]
    confidence_lower: List[float]
    confidence_upper: List[float]
    forecast_dates: List[datetime]
    model_type: str
    accuracy_score: float


@dataclass
class RiskScorecard:
    """Security risk scorecard."""
    overall_score: float
    category_scores: Dict[str, float]
    risk_level: str
    top_risks: List[Dict]
    improvement_areas: List[str]
    historical_comparison: Dict[str, float]


class PredictiveSecurityAnalytics:
    """AI-powered predictive analytics for security threats."""

    def __init__(self):
        self.threat_model: Optional[Any] = None
        self.trend_model: Optional[Any] = None
        self.scaler = StandardScaler() if SKLEARN_AVAILABLE else None

        self.historical_events: List[Dict] = []
        self.metric_history: Dict[str, List[Tuple[datetime, float]]] = defaultdict(list)

        self._prediction_counter = 0

    def _generate_prediction_id(self) -> str:
        """Generate unique prediction ID."""
        self._prediction_counter += 1
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        return f"PRED-{timestamp}-{self._prediction_counter:04d}"

    async def train_threat_predictor(
        self,
        historical_data: List[Dict],
        labels: List[int]
    ) -> bool:
        """Train the threat prediction model."""
        if not SKLEARN_AVAILABLE or len(historical_data) < 100:
            return False

        try:
            features = self._extract_prediction_features(historical_data)
            X = np.array(features)
            y = np.array(labels)

            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42
            )

            X_train_scaled = self.scaler.fit_transform(X_train)
            X_test_scaled = self.scaler.transform(X_test)

            self.threat_model = GradientBoostingClassifier(
                n_estimators=100,
                max_depth=5,
                random_state=42
            )
            self.threat_model.fit(X_train_scaled, y_train)

            accuracy = self.threat_model.score(X_test_scaled, y_test)
            logger.info(f"Trained threat predictor with accuracy: {accuracy:.2f}")

            return True

        except Exception as e:
            logger.error(f"Error training threat predictor: {e}")
            return False

    def _extract_prediction_features(self, data: List[Dict]) -> List[List[float]]:
        """Extract features for prediction model."""
        features = []

        for record in data:
            feature_vector = [
                record.get('alert_count_24h', 0),
                record.get('alert_count_7d', 0),
                record.get('unique_threats', 0),
                record.get('critical_alerts', 0),
                record.get('high_alerts', 0),
                record.get('failed_logins', 0),
                record.get('unusual_traffic', 0),
                record.get('vulnerability_count', 0),
                record.get('unpatched_systems', 0),
                record.get('policy_violations', 0),
                record.get('hour_of_day', 12),
                record.get('day_of_week', 3),
                record.get('is_weekend', 0),
                record.get('risk_score', 0.5),
            ]
            features.append(feature_vector)

        return features

    async def predict_threats(
        self,
        current_state: Dict
    ) -> List[ThreatPrediction]:
        """Predict potential security threats."""
        predictions = []

        rule_predictions = self._rule_based_predictions(current_state)
        predictions.extend(rule_predictions)

        if SKLEARN_AVAILABLE and self.threat_model:
            ml_predictions = await self._ml_based_predictions(current_state)
            predictions.extend(ml_predictions)

        predictions.sort(key=lambda x: x.probability, reverse=True)
        return predictions[:10]

    def _rule_based_predictions(self, state: Dict) -> List[ThreatPrediction]:
        """Generate predictions based on security rules."""
        predictions = []

        failed_logins = state.get('failed_logins_24h', 0)
        if failed_logins > 10:
            predictions.append(ThreatPrediction(
                prediction_id=self._generate_prediction_id(),
                prediction_type="credential_attack",
                target_entity="authentication_system",
                threat_category="Initial Access",
                probability=min(0.3 + (failed_logins - 10) * 0.05, 0.9),
                predicted_timeframe="24-48 hours",
                risk_factors=[
                    f"High failed login attempts: {failed_logins}",
                    "Potential brute force or credential stuffing attack"
                ],
                recommended_actions=[
                    "Enable account lockout policies",
                    "Implement MFA for all users",
                    "Review failed login sources"
                ],
                confidence=0.7
            ))

        critical_vulns = state.get('critical_vulnerabilities', 0)
        if critical_vulns > 0:
            predictions.append(ThreatPrediction(
                prediction_id=self._generate_prediction_id(),
                prediction_type="vulnerability_exploitation",
                target_entity="vulnerable_systems",
                threat_category="Exploitation",
                probability=0.4 + (critical_vulns * 0.1),
                predicted_timeframe="7 days",
                risk_factors=[
                    f"Critical vulnerabilities: {critical_vulns}",
                    "Unpatched systems increase attack surface"
                ],
                recommended_actions=[
                    "Prioritize patching critical vulnerabilities",
                    "Implement virtual patching if immediate patching not possible",
                    "Isolate vulnerable systems"
                ],
                confidence=0.8
            ))

        suspicious_traffic = state.get('suspicious_traffic_events', 0)
        if suspicious_traffic > 5:
            predictions.append(ThreatPrediction(
                prediction_id=self._generate_prediction_id(),
                prediction_type="data_exfiltration",
                target_entity="network_perimeter",
                threat_category="Exfiltration",
                probability=0.5 + (suspicious_traffic - 5) * 0.05,
                predicted_timeframe="24-72 hours",
                risk_factors=[
                    f"Suspicious network events: {suspicious_traffic}",
                    "Unusual outbound traffic patterns detected"
                ],
                recommended_actions=[
                    "Review outbound traffic logs",
                    "Implement DLP controls",
                    "Block suspicious destinations"
                ],
                confidence=0.65
            ))

        phishing_attempts = state.get('phishing_emails_blocked', 0)
        if phishing_attempts > 20:
            predictions.append(ThreatPrediction(
                prediction_id=self._generate_prediction_id(),
                prediction_type="targeted_phishing",
                target_entity="email_users",
                threat_category="Initial Access",
                probability=0.6 + (phishing_attempts - 20) * 0.02,
                predicted_timeframe="24-48 hours",
                risk_factors=[
                    f"High phishing volume: {phishing_attempts}",
                    "Organization may be targeted by phishing campaign"
                ],
                recommended_actions=[
                    "Send phishing awareness alert to users",
                    "Review email security rules",
                    "Enable additional email filtering"
                ],
                confidence=0.75
            ))

        return predictions

    async def _ml_based_predictions(self, state: Dict) -> List[ThreatPrediction]:
        """Generate ML-based predictions."""
        predictions = []

        try:
            features = self._extract_prediction_features([state])
            X = np.array(features)
            X_scaled = self.scaler.transform(X)

            proba = self.threat_model.predict_proba(X_scaled)[0]

            if proba[1] > 0.5:
                predictions.append(ThreatPrediction(
                    prediction_id=self._generate_prediction_id(),
                    prediction_type="ml_threat_prediction",
                    target_entity="organization",
                    threat_category="General Threat",
                    probability=float(proba[1]),
                    predicted_timeframe="24-72 hours",
                    risk_factors=self._identify_risk_factors(state),
                    recommended_actions=[
                        "Increase monitoring sensitivity",
                        "Review recent security events",
                        "Prepare incident response team"
                    ],
                    confidence=float(proba[1])
                ))

        except Exception as e:
            logger.error(f"Error in ML prediction: {e}")

        return predictions

    def _identify_risk_factors(self, state: Dict) -> List[str]:
        """Identify key risk factors from current state."""
        risk_factors = []

        thresholds = {
            'failed_logins_24h': (10, "High failed login attempts"),
            'critical_vulnerabilities': (1, "Critical vulnerabilities present"),
            'suspicious_traffic_events': (5, "Suspicious network activity"),
            'unpatched_systems': (5, "Multiple unpatched systems"),
            'policy_violations': (3, "Policy compliance issues"),
        }

        for metric, (threshold, message) in thresholds.items():
            value = state.get(metric, 0)
            if value > threshold:
                risk_factors.append(f"{message}: {value}")

        return risk_factors if risk_factors else ["Elevated threat indicators detected"]

    def record_metric(self, metric_name: str, value: float):
        """Record a metric for trend analysis."""
        self.metric_history[metric_name].append((datetime.utcnow(), value))

        if len(self.metric_history[metric_name]) > 10000:
            self.metric_history[metric_name] = \
                self.metric_history[metric_name][-10000:]

    async def analyze_trends(self) -> List[TrendAnalysis]:
        """Analyze security metric trends."""
        trends = []

        for metric_name, history in self.metric_history.items():
            if len(history) < 10:
                continue

            trend = self._calculate_trend(metric_name, history)
            trends.append(trend)

        return trends

    def _calculate_trend(
        self,
        metric_name: str,
        history: List[Tuple[datetime, float]]
    ) -> TrendAnalysis:
        """Calculate trend for a single metric."""
        values = [v for _, v in history]

        recent_values = values[-24:]
        older_values = values[-168:-24] if len(values) > 168 else values[:-24]

        current_avg = sum(recent_values) / len(recent_values)
        older_avg = sum(older_values) / len(older_values) if older_values else current_avg

        if older_avg > 0:
            change_rate = (current_avg - older_avg) / older_avg
        else:
            change_rate = 0.0

        if change_rate > 0.1:
            direction = "increasing"
        elif change_rate < -0.1:
            direction = "decreasing"
        else:
            direction = "stable"

        forecast_7d = current_avg * (1 + change_rate)
        forecast_30d = current_avg * (1 + change_rate * 4)

        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / len(values)
        std = variance ** 0.5

        anomaly_prob = 0.0
        if std > 0:
            z_score = abs(current_avg - mean) / std
            if z_score > 3:
                anomaly_prob = 0.9
            elif z_score > 2:
                anomaly_prob = 0.6
            elif z_score > 1.5:
                anomaly_prob = 0.3

        return TrendAnalysis(
            metric_name=metric_name,
            current_value=current_avg,
            trend_direction=direction,
            change_rate=change_rate,
            forecast_7d=max(0, forecast_7d),
            forecast_30d=max(0, forecast_30d),
            anomaly_probability=anomaly_prob
        )

    async def get_risk_forecast(self, days: int = 7) -> Dict:
        """Generate risk forecast for the specified period."""
        trends = await self.analyze_trends()

        threat_indicators = {
            'alert_count': 0.3,
            'critical_alerts': 0.5,
            'failed_logins': 0.2,
            'vulnerability_count': 0.4,
            'suspicious_traffic': 0.35,
        }

        risk_score = 0.0
        contributing_factors = []

        for trend in trends:
            weight = threat_indicators.get(trend.metric_name, 0.1)

            if trend.trend_direction == "increasing":
                impact = weight * (1 + trend.change_rate)
            else:
                impact = weight * (1 - abs(trend.change_rate) * 0.5)

            risk_score += impact

            if trend.anomaly_probability > 0.5:
                contributing_factors.append({
                    "metric": trend.metric_name,
                    "direction": trend.trend_direction,
                    "change_rate": f"{trend.change_rate * 100:.1f}%",
                    "anomaly_probability": trend.anomaly_probability
                })

        risk_score = min(risk_score, 1.0)

        if risk_score > 0.7:
            risk_level = "critical"
        elif risk_score > 0.5:
            risk_level = "high"
        elif risk_score > 0.3:
            risk_level = "medium"
        else:
            risk_level = "low"

        return {
            "forecast_period_days": days,
            "overall_risk_score": risk_score,
            "risk_level": risk_level,
            "contributing_factors": contributing_factors,
            "trends": [
                {
                    "metric": t.metric_name,
                    "current": t.current_value,
                    "direction": t.trend_direction,
                    f"forecast_{days}d": t.forecast_7d if days <= 7 else t.forecast_30d
                }
                for t in trends
            ],
            "recommendations": self._generate_forecast_recommendations(risk_level, contributing_factors)
        }

    def _generate_forecast_recommendations(
        self,
        risk_level: str,
        factors: List[Dict]
    ) -> List[str]:
        """Generate recommendations based on risk forecast."""
        recommendations = []

        if risk_level in ["critical", "high"]:
            recommendations.append("Increase security monitoring and alerting sensitivity")
            recommendations.append("Review and update incident response procedures")
            recommendations.append("Consider temporary additional security controls")

        for factor in factors:
            metric = factor.get("metric", "")
            direction = factor.get("direction", "")

            if "alert" in metric and direction == "increasing":
                recommendations.append("Investigate root cause of increasing alerts")
            elif "vulnerability" in metric:
                recommendations.append("Prioritize vulnerability remediation")
            elif "login" in metric and direction == "increasing":
                recommendations.append("Review authentication policies and implement MFA")
            elif "traffic" in metric:
                recommendations.append("Enhance network monitoring and DLP controls")

        return list(set(recommendations))[:5]

    async def forecast_time_series(
        self,
        metric_name: str,
        forecast_days: int = 7
    ) -> Optional[TimeSeriesForecast]:
        """Generate time-series forecast for a specific metric."""
        if metric_name not in self.metric_history:
            return None

        history = self.metric_history[metric_name]
        if len(history) < 30:
            return None

        try:
            # Extract time and values
            times = [(t - history[0][0]).total_seconds() / 3600 for t, _ in history]  # hours
            values = [v for _, v in history]

            X = np.array(times).reshape(-1, 1)
            y = np.array(values)

            # Fit linear regression for trend
            if SKLEARN_AVAILABLE:
                model = LinearRegression()
                model.fit(X, y)

                # Generate future timestamps
                last_time = times[-1]
                future_times = [last_time + (i + 1) * 24 for i in range(forecast_days)]  # daily
                X_future = np.array(future_times).reshape(-1, 1)

                # Predict
                forecast_values = model.predict(X_future)

                # Calculate confidence intervals
                residuals = y - model.predict(X)
                std_error = np.std(residuals)

                confidence_lower = [max(0, v - 1.96 * std_error) for v in forecast_values]
                confidence_upper = [v + 1.96 * std_error for v in forecast_values]

                # Calculate accuracy (R-squared)
                ss_res = np.sum(residuals ** 2)
                ss_tot = np.sum((y - np.mean(y)) ** 2)
                accuracy = 1 - (ss_res / ss_tot) if ss_tot > 0 else 0

                # Generate forecast dates
                base_date = datetime.utcnow()
                forecast_dates = [base_date + timedelta(days=i + 1) for i in range(forecast_days)]

                return TimeSeriesForecast(
                    metric_name=metric_name,
                    forecast_values=forecast_values.tolist(),
                    confidence_lower=confidence_lower,
                    confidence_upper=confidence_upper,
                    forecast_dates=forecast_dates,
                    model_type="linear_regression",
                    accuracy_score=max(0, min(1, accuracy))
                )

        except Exception as e:
            logger.error(f"Time series forecast error: {e}")

        return None

    async def detect_seasonal_patterns(self, metric_name: str) -> Dict:
        """Detect seasonal patterns in security metrics."""
        if metric_name not in self.metric_history:
            return {"has_pattern": False}

        history = self.metric_history[metric_name]
        if len(history) < 168:  # Need at least a week of hourly data
            return {"has_pattern": False}

        try:
            values = [v for _, v in history]

            # Analyze hourly patterns
            hourly_values = defaultdict(list)
            for timestamp, value in history:
                hour = timestamp.hour
                hourly_values[hour].append(value)

            hourly_avg = {h: np.mean(v) for h, v in hourly_values.items()}

            # Analyze daily patterns
            daily_values = defaultdict(list)
            for timestamp, value in history:
                day = timestamp.weekday()
                daily_values[day].append(value)

            daily_avg = {d: np.mean(v) for d, v in daily_values.items()}

            # Detect patterns
            hourly_variance = np.std(list(hourly_avg.values()))
            daily_variance = np.std(list(daily_avg.values()))
            overall_mean = np.mean(values)

            patterns = {
                "has_pattern": False,
                "hourly_pattern": None,
                "daily_pattern": None,
                "peak_hours": [],
                "peak_days": [],
                "low_activity_hours": [],
                "weekend_effect": None
            }

            # Significant hourly pattern (CV > 0.2)
            if overall_mean > 0 and hourly_variance / overall_mean > 0.2:
                patterns["has_pattern"] = True
                patterns["hourly_pattern"] = "detected"
                sorted_hours = sorted(hourly_avg.items(), key=lambda x: x[1], reverse=True)
                patterns["peak_hours"] = [h for h, _ in sorted_hours[:3]]
                patterns["low_activity_hours"] = [h for h, _ in sorted_hours[-3:]]

            # Significant daily pattern
            if overall_mean > 0 and daily_variance / overall_mean > 0.15:
                patterns["has_pattern"] = True
                patterns["daily_pattern"] = "detected"
                sorted_days = sorted(daily_avg.items(), key=lambda x: x[1], reverse=True)
                day_names = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
                patterns["peak_days"] = [day_names[d] for d, _ in sorted_days[:2]]

            # Weekend effect
            weekday_avg = np.mean([daily_avg.get(d, 0) for d in range(5)])
            weekend_avg = np.mean([daily_avg.get(d, 0) for d in [5, 6]])
            if weekend_avg > 0:
                weekend_ratio = weekday_avg / weekend_avg
                if weekend_ratio > 1.5:
                    patterns["weekend_effect"] = "lower_on_weekends"
                elif weekend_ratio < 0.7:
                    patterns["weekend_effect"] = "higher_on_weekends"

            return patterns

        except Exception as e:
            logger.error(f"Seasonal pattern detection error: {e}")
            return {"has_pattern": False, "error": str(e)}

    async def generate_risk_scorecard(self, current_state: Dict) -> RiskScorecard:
        """Generate comprehensive security risk scorecard."""
        category_scores = {}
        top_risks = []
        improvement_areas = []

        # Network Security Score
        network_score = 100
        if current_state.get('suspicious_traffic_events', 0) > 0:
            network_score -= min(30, current_state['suspicious_traffic_events'] * 3)
        if current_state.get('open_ports', 0) > 100:
            network_score -= 10
        if not current_state.get('firewall_enabled', True):
            network_score -= 30
        category_scores['network'] = max(0, network_score)

        if network_score < 70:
            top_risks.append({
                "category": "network",
                "description": "Network security posture needs improvement",
                "score": network_score
            })
            improvement_areas.append("Review and harden network security controls")

        # Endpoint Security Score
        endpoint_score = 100
        if current_state.get('unpatched_systems', 0) > 0:
            endpoint_score -= min(40, current_state['unpatched_systems'] * 5)
        if current_state.get('malware_detections', 0) > 0:
            endpoint_score -= min(30, current_state['malware_detections'] * 10)
        if not current_state.get('antivirus_updated', True):
            endpoint_score -= 20
        category_scores['endpoint'] = max(0, endpoint_score)

        if endpoint_score < 70:
            top_risks.append({
                "category": "endpoint",
                "description": "Endpoint protection requires attention",
                "score": endpoint_score
            })
            improvement_areas.append("Update and patch endpoint systems")

        # Identity & Access Score
        identity_score = 100
        if current_state.get('failed_logins_24h', 0) > 10:
            identity_score -= min(30, (current_state['failed_logins_24h'] - 10) * 2)
        if current_state.get('privilege_violations', 0) > 0:
            identity_score -= min(40, current_state['privilege_violations'] * 10)
        if not current_state.get('mfa_enabled', False):
            identity_score -= 20
        category_scores['identity'] = max(0, identity_score)

        if identity_score < 70:
            top_risks.append({
                "category": "identity",
                "description": "Identity and access management issues detected",
                "score": identity_score
            })
            improvement_areas.append("Strengthen authentication and access controls")

        # Vulnerability Score
        vuln_score = 100
        critical_vulns = current_state.get('critical_vulnerabilities', 0)
        high_vulns = current_state.get('high_vulnerabilities', 0)
        vuln_score -= min(50, critical_vulns * 15)
        vuln_score -= min(30, high_vulns * 5)
        category_scores['vulnerability'] = max(0, vuln_score)

        if vuln_score < 70:
            top_risks.append({
                "category": "vulnerability",
                "description": f"{critical_vulns} critical vulnerabilities need immediate attention",
                "score": vuln_score
            })
            improvement_areas.append("Prioritize patching critical vulnerabilities")

        # Data Protection Score
        data_score = 100
        if current_state.get('data_exfiltration_attempts', 0) > 0:
            data_score -= min(40, current_state['data_exfiltration_attempts'] * 20)
        if not current_state.get('encryption_enabled', True):
            data_score -= 30
        if current_state.get('sensitive_data_exposed', 0) > 0:
            data_score -= 30
        category_scores['data_protection'] = max(0, data_score)

        if data_score < 70:
            top_risks.append({
                "category": "data_protection",
                "description": "Data protection controls need strengthening",
                "score": data_score
            })
            improvement_areas.append("Review and enhance data loss prevention controls")

        # Calculate overall score (weighted average)
        weights = {
            'network': 0.2,
            'endpoint': 0.25,
            'identity': 0.2,
            'vulnerability': 0.2,
            'data_protection': 0.15
        }
        overall_score = sum(category_scores[k] * weights.get(k, 0.1) for k in category_scores)

        # Determine risk level
        if overall_score >= 80:
            risk_level = "low"
        elif overall_score >= 60:
            risk_level = "medium"
        elif overall_score >= 40:
            risk_level = "high"
        else:
            risk_level = "critical"

        # Historical comparison (mock data - would come from database in real implementation)
        historical_comparison = {
            "week_ago": overall_score + np.random.uniform(-5, 5),
            "month_ago": overall_score + np.random.uniform(-10, 10),
            "quarter_ago": overall_score + np.random.uniform(-15, 15)
        }

        return RiskScorecard(
            overall_score=round(overall_score, 1),
            category_scores={k: round(v, 1) for k, v in category_scores.items()},
            risk_level=risk_level,
            top_risks=sorted(top_risks, key=lambda x: x['score'])[:5],
            improvement_areas=improvement_areas[:5],
            historical_comparison={k: round(v, 1) for k, v in historical_comparison.items()}
        )

    async def predict_attack_chain(self, recent_events: List[Dict]) -> List[Dict]:
        """Predict potential attack chain based on recent events."""
        attack_chains = []

        # Define attack chain patterns
        patterns = [
            {
                "name": "Credential Theft Chain",
                "stages": ["reconnaissance", "initial_access", "credential_access", "lateral_movement", "exfiltration"],
                "indicators": {
                    "reconnaissance": ["port_scan", "service_discovery"],
                    "initial_access": ["phishing", "brute_force"],
                    "credential_access": ["failed_logins", "credential_dump"],
                    "lateral_movement": ["unusual_connections", "admin_access"],
                    "exfiltration": ["large_transfer", "unusual_destination"]
                }
            },
            {
                "name": "Ransomware Chain",
                "stages": ["initial_access", "execution", "persistence", "defense_evasion", "impact"],
                "indicators": {
                    "initial_access": ["malicious_email", "drive_by"],
                    "execution": ["suspicious_process", "script_execution"],
                    "persistence": ["registry_modification", "scheduled_task"],
                    "defense_evasion": ["av_disabled", "log_cleared"],
                    "impact": ["file_encryption", "ransom_note"]
                }
            },
            {
                "name": "Data Exfiltration Chain",
                "stages": ["reconnaissance", "collection", "staging", "exfiltration"],
                "indicators": {
                    "reconnaissance": ["file_search", "user_enumeration"],
                    "collection": ["large_file_access", "database_query"],
                    "staging": ["compression", "archive_creation"],
                    "exfiltration": ["cloud_upload", "unusual_egress"]
                }
            }
        ]

        # Analyze recent events against patterns
        for pattern in patterns:
            matched_stages = []
            confidence = 0

            for stage in pattern["stages"]:
                stage_indicators = pattern["indicators"].get(stage, [])
                for event in recent_events:
                    event_type = event.get("type", "").lower()
                    for indicator in stage_indicators:
                        if indicator in event_type:
                            matched_stages.append({
                                "stage": stage,
                                "indicator": indicator,
                                "event": event
                            })
                            confidence += 0.15
                            break

            if len(matched_stages) >= 2:
                # Calculate next likely stage
                completed_stages = [m["stage"] for m in matched_stages]
                next_stages = []
                for i, stage in enumerate(pattern["stages"]):
                    if stage not in completed_stages and i < len(pattern["stages"]):
                        next_stages.append(stage)
                        break

                attack_chains.append({
                    "chain_name": pattern["name"],
                    "confidence": min(confidence, 0.95),
                    "matched_stages": matched_stages,
                    "predicted_next_stage": next_stages[0] if next_stages else None,
                    "recommended_actions": self._get_chain_recommendations(pattern["name"], next_stages)
                })

        return sorted(attack_chains, key=lambda x: x["confidence"], reverse=True)

    def _get_chain_recommendations(self, chain_name: str, next_stages: List[str]) -> List[str]:
        """Get recommendations based on predicted attack chain."""
        recommendations = []

        if "Credential" in chain_name:
            recommendations.extend([
                "Reset potentially compromised credentials",
                "Enable MFA for all accounts",
                "Review privileged access logs"
            ])

        if "Ransomware" in chain_name:
            recommendations.extend([
                "Verify backup integrity",
                "Isolate potentially affected systems",
                "Enable enhanced endpoint monitoring"
            ])

        if "Exfiltration" in chain_name:
            recommendations.extend([
                "Review DLP alerts and policies",
                "Monitor egress traffic patterns",
                "Audit sensitive data access"
            ])

        if next_stages:
            recommendations.insert(0, f"Focus defenses on preventing: {', '.join(next_stages)}")

        return recommendations[:5]

    async def get_comprehensive_forecast(self, days: int = 7) -> Dict:
        """Get comprehensive security forecast with all analytics."""
        result = {
            "forecast_period_days": days,
            "generated_at": datetime.utcnow().isoformat(),
            "risk_forecast": None,
            "metric_forecasts": [],
            "seasonal_patterns": {},
            "threat_predictions": [],
            "recommendations": []
        }

        # Get risk forecast
        try:
            risk = await self.get_risk_forecast(days)
            result["risk_forecast"] = risk
        except Exception:
            pass

        # Get forecasts for key metrics
        key_metrics = ['alert_count', 'critical_alerts', 'failed_logins', 'vulnerability_count']
        for metric in key_metrics:
            forecast = await self.forecast_time_series(metric, days)
            if forecast:
                result["metric_forecasts"].append({
                    "metric": forecast.metric_name,
                    "values": forecast.forecast_values,
                    "accuracy": forecast.accuracy_score
                })

        # Detect seasonal patterns
        for metric in key_metrics:
            patterns = await self.detect_seasonal_patterns(metric)
            if patterns.get("has_pattern"):
                result["seasonal_patterns"][metric] = patterns

        # Consolidate recommendations
        if result["risk_forecast"]:
            result["recommendations"].extend(result["risk_forecast"].get("recommendations", []))

        return result

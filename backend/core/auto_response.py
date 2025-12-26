import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum
from loguru import logger

from modules.threat_intel import SecurityLogger, EventSeverity, EventCategory


class ResponseAction(Enum):
    BLOCK_IP = "block_ip"
    QUARANTINE_FILE = "quarantine_file"
    DISABLE_USER = "disable_user"
    ISOLATE_ENDPOINT = "isolate_endpoint"
    SEND_ALERT = "send_alert"
    RATE_LIMIT = "rate_limit"
    KILL_PROCESS = "kill_process"
    CAPTURE_FORENSICS = "capture_forensics"
    RESET_PASSWORD = "reset_password"
    REVOKE_TOKENS = "revoke_tokens"
    BLOCK_DOMAIN = "block_domain"
    ENABLE_ENHANCED_LOGGING = "enable_enhanced_logging"


class ConditionOperator(Enum):
    AND = "and"
    OR = "or"
    NOT = "not"


class ApprovalStatus(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    ESCALATED = "escalated"


@dataclass
class RuleCondition:
    """A single condition in a rule."""
    field: str
    operator: str  # eq, gt, lt, gte, lte, contains, in, regex
    value: any

    def evaluate(self, event: Dict) -> bool:
        """Evaluate condition against an event."""
        field_value = event.get(self.field)
        if field_value is None:
            return False

        if self.operator == "eq":
            return field_value == self.value
        elif self.operator == "gt":
            return field_value > self.value
        elif self.operator == "lt":
            return field_value < self.value
        elif self.operator == "gte":
            return field_value >= self.value
        elif self.operator == "lte":
            return field_value <= self.value
        elif self.operator == "contains":
            return self.value in str(field_value)
        elif self.operator == "in":
            return field_value in self.value
        elif self.operator == "regex":
            import re
            return bool(re.match(self.value, str(field_value)))
        return False


@dataclass
class CompositeCondition:
    """Composite condition with AND/OR/NOT logic."""
    operator: ConditionOperator
    conditions: List[any]  # Can be RuleCondition or CompositeCondition

    def evaluate(self, event: Dict) -> bool:
        """Evaluate composite condition against an event."""
        if self.operator == ConditionOperator.AND:
            return all(c.evaluate(event) for c in self.conditions)
        elif self.operator == ConditionOperator.OR:
            return any(c.evaluate(event) for c in self.conditions)
        elif self.operator == ConditionOperator.NOT:
            return not self.conditions[0].evaluate(event) if self.conditions else False
        return False


@dataclass
class ApprovalRequest:
    """Request for action approval."""
    request_id: str
    execution_id: str
    rule_id: str
    requested_at: datetime
    requested_by: str  # system or user ID
    approvers: List[str]
    status: ApprovalStatus = ApprovalStatus.PENDING
    expires_at: Optional[datetime] = None
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None
    escalation_level: int = 0

    def is_expired(self) -> bool:
        if self.expires_at and datetime.utcnow() > self.expires_at:
            return True
        return False


@dataclass
class RollbackAction:
    """Record of an action that can be rolled back."""
    rollback_id: str
    execution_id: str
    action: ResponseAction
    target: str
    original_state: Dict
    applied_at: datetime
    rolled_back: bool = False
    rolled_back_at: Optional[datetime] = None


@dataclass
class ResponseRule:
    """Auto-response rule configuration."""
    rule_id: str
    name: str
    description: str
    trigger_conditions: Dict
    actions: List[ResponseAction]
    severity_threshold: EventSeverity
    cooldown_minutes: int = 5
    enabled: bool = True
    requires_approval: bool = False
    last_triggered: Optional[datetime] = None
    composite_conditions: Optional[CompositeCondition] = None
    approval_timeout_minutes: int = 30
    approvers: List[str] = field(default_factory=list)
    escalation_chain: List[str] = field(default_factory=list)
    rollback_enabled: bool = True
    priority: int = 5  # 1 = highest, 10 = lowest
    tags: List[str] = field(default_factory=list)


@dataclass
class ResponseExecution:
    """Record of an auto-response execution."""
    execution_id: str
    rule_id: str
    trigger_event: Dict
    actions_taken: List[str]
    status: str  # pending, executed, failed, cancelled
    executed_at: datetime
    result: Optional[str] = None


class AutoResponseEngine:
    """Automated incident response engine with advanced workflows."""

    def __init__(self, security_logger: SecurityLogger):
        self.logger = security_logger
        self.rules: Dict[str, ResponseRule] = {}
        self.executions: List[ResponseExecution] = []
        self.blocked_ips: set = set()
        self.quarantined_files: set = set()
        self.disabled_users: set = set()
        self.isolated_endpoints: set = set()
        self.blocked_domains: set = set()
        self.rate_limited_ips: Dict[str, datetime] = {}

        self._execution_counter = 0
        self._approval_counter = 0
        self._rollback_counter = 0
        self._action_handlers: Dict[ResponseAction, Callable] = {}

        # Enhanced tracking
        self.approval_requests: Dict[str, ApprovalRequest] = {}
        self.rollback_actions: Dict[str, RollbackAction] = {}
        self.execution_history: List[Dict] = []
        self.rule_conflicts: List[Dict] = []

        self._initialize_default_rules()

    def _generate_execution_id(self) -> str:
        """Generate unique execution ID."""
        self._execution_counter += 1
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        return f"RSP-{timestamp}-{self._execution_counter:04d}"

    def _initialize_default_rules(self):
        """Initialize default response rules."""
        default_rules = [
            ResponseRule(
                rule_id="RULE-001",
                name="Block Malicious IP",
                description="Automatically block IPs flagged as malicious",
                trigger_conditions={
                    "event_type": "malicious_ip_detected",
                    "confidence_threshold": 0.8
                },
                actions=[ResponseAction.BLOCK_IP, ResponseAction.SEND_ALERT],
                severity_threshold=EventSeverity.HIGH,
                cooldown_minutes=30
            ),
            ResponseRule(
                rule_id="RULE-002",
                name="Quarantine Malware",
                description="Quarantine files detected as malware",
                trigger_conditions={
                    "event_type": "malware_detected",
                    "confidence_threshold": 0.9
                },
                actions=[ResponseAction.QUARANTINE_FILE, ResponseAction.SEND_ALERT, ResponseAction.CAPTURE_FORENSICS],
                severity_threshold=EventSeverity.CRITICAL,
                cooldown_minutes=0
            ),
            ResponseRule(
                rule_id="RULE-003",
                name="Brute Force Protection",
                description="Block IP after multiple failed login attempts",
                trigger_conditions={
                    "event_type": "failed_login",
                    "threshold_count": 5,
                    "time_window_minutes": 10
                },
                actions=[ResponseAction.BLOCK_IP, ResponseAction.RATE_LIMIT],
                severity_threshold=EventSeverity.MEDIUM,
                cooldown_minutes=60
            ),
            ResponseRule(
                rule_id="RULE-004",
                name="Suspicious Process Termination",
                description="Kill processes identified as malicious",
                trigger_conditions={
                    "event_type": "suspicious_process",
                    "risk_score_threshold": 0.8
                },
                actions=[ResponseAction.KILL_PROCESS, ResponseAction.CAPTURE_FORENSICS],
                severity_threshold=EventSeverity.HIGH,
                requires_approval=True
            ),
            ResponseRule(
                rule_id="RULE-005",
                name="DDoS Mitigation",
                description="Rate limit and block during DDoS attacks",
                trigger_conditions={
                    "event_type": "ddos_detected",
                    "packet_threshold": 10000
                },
                actions=[ResponseAction.RATE_LIMIT, ResponseAction.BLOCK_IP, ResponseAction.SEND_ALERT],
                severity_threshold=EventSeverity.CRITICAL,
                cooldown_minutes=5
            ),
            ResponseRule(
                rule_id="RULE-006",
                name="Data Exfiltration Prevention",
                description="Block connections during suspected data exfiltration",
                trigger_conditions={
                    "event_type": "data_exfiltration",
                    "bytes_threshold": 100000000
                },
                actions=[ResponseAction.BLOCK_IP, ResponseAction.ISOLATE_ENDPOINT, ResponseAction.CAPTURE_FORENSICS],
                severity_threshold=EventSeverity.CRITICAL,
                cooldown_minutes=0
            ),
            ResponseRule(
                rule_id="RULE-007",
                name="Compromised Account Response",
                description="Disable user accounts showing signs of compromise",
                trigger_conditions={
                    "event_type": "account_compromise",
                    "indicators": ["unusual_location", "impossible_travel", "credential_stuffing"]
                },
                actions=[ResponseAction.DISABLE_USER, ResponseAction.SEND_ALERT],
                severity_threshold=EventSeverity.HIGH,
                requires_approval=True
            ),
        ]

        for rule in default_rules:
            self.rules[rule.rule_id] = rule

    def register_action_handler(self, action: ResponseAction, handler: Callable):
        """Register a handler function for a response action."""
        self._action_handlers[action] = handler
        logger.info(f"Registered handler for action: {action.value}")

    async def evaluate_event(self, event: Dict) -> Optional[ResponseExecution]:
        """Evaluate an event against response rules."""
        event_type = event.get("type")
        severity = event.get("severity", "medium")

        for rule in self.rules.values():
            if not rule.enabled:
                continue

            if rule.last_triggered:
                cooldown_end = rule.last_triggered + timedelta(minutes=rule.cooldown_minutes)
                if datetime.utcnow() < cooldown_end:
                    continue

            if self._matches_conditions(event, rule):
                if rule.requires_approval:
                    execution = await self._create_pending_execution(rule, event)
                    logger.info(f"Created pending execution {execution.execution_id} requiring approval")
                else:
                    execution = await self._execute_response(rule, event)
                return execution

        return None

    def _matches_conditions(self, event: Dict, rule: ResponseRule) -> bool:
        """Check if event matches rule conditions."""
        conditions = rule.trigger_conditions

        if "event_type" in conditions:
            if event.get("type") != conditions["event_type"]:
                return False

        if "confidence_threshold" in conditions:
            confidence = event.get("confidence", 0)
            if confidence < conditions["confidence_threshold"]:
                return False

        if "risk_score_threshold" in conditions:
            risk_score = event.get("risk_score", 0)
            if risk_score < conditions["risk_score_threshold"]:
                return False

        if "threshold_count" in conditions:
            count = event.get("count", 0)
            if count < conditions["threshold_count"]:
                return False

        return True

    async def _execute_response(
        self,
        rule: ResponseRule,
        event: Dict
    ) -> ResponseExecution:
        """Execute response actions for a rule."""
        execution = ResponseExecution(
            execution_id=self._generate_execution_id(),
            rule_id=rule.rule_id,
            trigger_event=event,
            actions_taken=[],
            status="pending",
            executed_at=datetime.utcnow()
        )

        try:
            for action in rule.actions:
                result = await self._execute_action(action, event)
                execution.actions_taken.append(f"{action.value}: {result}")

            execution.status = "executed"
            rule.last_triggered = datetime.utcnow()

            await self.logger.log_event(
                category=EventCategory.SYSTEM,
                severity=EventSeverity.INFO,
                source="auto_response",
                action="response_executed",
                description=f"Auto-response rule {rule.name} executed",
                raw_data={
                    "rule_id": rule.rule_id,
                    "execution_id": execution.execution_id,
                    "actions": execution.actions_taken
                }
            )

            logger.info(f"Executed response {execution.execution_id} for rule {rule.name}")

        except Exception as e:
            execution.status = "failed"
            execution.result = str(e)
            logger.error(f"Failed to execute response {execution.execution_id}: {e}")

        self.executions.append(execution)
        return execution

    async def _execute_action(self, action: ResponseAction, event: Dict) -> str:
        """Execute a single response action."""
        if action in self._action_handlers:
            return await self._action_handlers[action](event)

        if action == ResponseAction.BLOCK_IP:
            ip = event.get("source_ip") or event.get("ip")
            if ip:
                self.blocked_ips.add(ip)
                return f"Blocked IP: {ip}"
            return "No IP to block"

        elif action == ResponseAction.QUARANTINE_FILE:
            file_path = event.get("file_path")
            if file_path:
                self.quarantined_files.add(file_path)
                return f"Quarantined: {file_path}"
            return "No file to quarantine"

        elif action == ResponseAction.DISABLE_USER:
            user = event.get("user") or event.get("username")
            if user:
                self.disabled_users.add(user)
                return f"Disabled user: {user}"
            return "No user to disable"

        elif action == ResponseAction.ISOLATE_ENDPOINT:
            endpoint = event.get("endpoint") or event.get("hostname")
            if endpoint:
                self.isolated_endpoints.add(endpoint)
                return f"Isolated endpoint: {endpoint}"
            return "No endpoint to isolate"

        elif action == ResponseAction.SEND_ALERT:
            return "Alert sent to security team"

        elif action == ResponseAction.RATE_LIMIT:
            ip = event.get("source_ip") or event.get("ip")
            return f"Rate limit applied to: {ip}"

        elif action == ResponseAction.KILL_PROCESS:
            pid = event.get("pid")
            return f"Process {pid} termination requested"

        elif action == ResponseAction.CAPTURE_FORENSICS:
            return "Forensic capture initiated"

        return f"Unknown action: {action.value}"

    async def _create_pending_execution(
        self,
        rule: ResponseRule,
        event: Dict
    ) -> ResponseExecution:
        """Create a pending execution requiring approval."""
        execution = ResponseExecution(
            execution_id=self._generate_execution_id(),
            rule_id=rule.rule_id,
            trigger_event=event,
            actions_taken=[],
            status="pending_approval",
            executed_at=datetime.utcnow()
        )

        self.executions.append(execution)
        return execution

    async def approve_execution(self, execution_id: str) -> bool:
        """Approve a pending execution."""
        for execution in self.executions:
            if execution.execution_id == execution_id and execution.status == "pending_approval":
                rule = self.rules.get(execution.rule_id)
                if rule:
                    await self._execute_response(rule, execution.trigger_event)
                    return True
        return False

    async def cancel_execution(self, execution_id: str) -> bool:
        """Cancel a pending execution."""
        for execution in self.executions:
            if execution.execution_id == execution_id and execution.status == "pending_approval":
                execution.status = "cancelled"
                return True
        return False

    def add_rule(self, rule: ResponseRule):
        """Add a new response rule."""
        self.rules[rule.rule_id] = rule
        logger.info(f"Added response rule: {rule.name}")

    def update_rule(self, rule_id: str, updates: Dict) -> bool:
        """Update an existing rule."""
        if rule_id in self.rules:
            rule = self.rules[rule_id]
            for key, value in updates.items():
                if hasattr(rule, key):
                    setattr(rule, key, value)
            return True
        return False

    def enable_rule(self, rule_id: str) -> bool:
        """Enable a rule."""
        if rule_id in self.rules:
            self.rules[rule_id].enabled = True
            return True
        return False

    def disable_rule(self, rule_id: str) -> bool:
        """Disable a rule."""
        if rule_id in self.rules:
            self.rules[rule_id].enabled = False
            return True
        return False

    def unblock_ip(self, ip: str) -> bool:
        """Remove an IP from the blocked list."""
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
            logger.info(f"Unblocked IP: {ip}")
            return True
        return False

    def is_ip_blocked(self, ip: str) -> bool:
        """Check if an IP is blocked."""
        return ip in self.blocked_ips

    def get_blocked_ips(self) -> List[str]:
        """Get list of blocked IPs."""
        return list(self.blocked_ips)

    def get_executions(
        self,
        status: str = None,
        limit: int = 100
    ) -> List[ResponseExecution]:
        """Get response executions."""
        executions = self.executions

        if status:
            executions = [e for e in executions if e.status == status]

        return executions[-limit:]

    def get_rules(self) -> List[Dict]:
        """Get all rules."""
        return [
            {
                "rule_id": rule.rule_id,
                "name": rule.name,
                "description": rule.description,
                "actions": [a.value for a in rule.actions],
                "enabled": rule.enabled,
                "requires_approval": rule.requires_approval,
                "last_triggered": rule.last_triggered.isoformat() if rule.last_triggered else None
            }
            for rule in self.rules.values()
        ]

    def get_statistics(self) -> Dict:
        """Get auto-response statistics."""
        total = len(self.executions)
        by_status = {}
        by_rule = {}

        for execution in self.executions:
            by_status[execution.status] = by_status.get(execution.status, 0) + 1
            by_rule[execution.rule_id] = by_rule.get(execution.rule_id, 0) + 1

        return {
            "total_executions": total,
            "by_status": by_status,
            "by_rule": by_rule,
            "blocked_ips": len(self.blocked_ips),
            "quarantined_files": len(self.quarantined_files),
            "disabled_users": len(self.disabled_users),
            "isolated_endpoints": len(self.isolated_endpoints),
            "blocked_domains": len(self.blocked_domains),
            "rules_count": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
            "pending_approvals": len([r for r in self.approval_requests.values() if r.status == ApprovalStatus.PENDING]),
            "rollback_available": len([r for r in self.rollback_actions.values() if not r.rolled_back])
        }

    def _generate_approval_id(self) -> str:
        """Generate unique approval request ID."""
        self._approval_counter += 1
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        return f"APR-{timestamp}-{self._approval_counter:04d}"

    def _generate_rollback_id(self) -> str:
        """Generate unique rollback ID."""
        self._rollback_counter += 1
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        return f"RBK-{timestamp}-{self._rollback_counter:04d}"

    async def create_approval_request(
        self,
        execution: ResponseExecution,
        rule: ResponseRule
    ) -> ApprovalRequest:
        """Create an approval request for a pending execution."""
        expires_at = datetime.utcnow() + timedelta(minutes=rule.approval_timeout_minutes)

        request = ApprovalRequest(
            request_id=self._generate_approval_id(),
            execution_id=execution.execution_id,
            rule_id=rule.rule_id,
            requested_at=datetime.utcnow(),
            requested_by="system",
            approvers=rule.approvers or ["admin"],
            expires_at=expires_at
        )

        self.approval_requests[request.request_id] = request

        await self.logger.log_event(
            category=EventCategory.SYSTEM,
            severity=EventSeverity.INFO,
            source="auto_response",
            action="approval_requested",
            description=f"Approval requested for rule {rule.name}",
            raw_data={
                "request_id": request.request_id,
                "execution_id": execution.execution_id,
                "expires_at": expires_at.isoformat()
            }
        )

        return request

    async def approve_request(
        self,
        request_id: str,
        approver: str,
        notes: str = None
    ) -> bool:
        """Approve a pending approval request."""
        request = self.approval_requests.get(request_id)
        if not request:
            return False

        if request.status != ApprovalStatus.PENDING:
            return False

        if request.is_expired():
            request.status = ApprovalStatus.EXPIRED
            return False

        request.status = ApprovalStatus.APPROVED
        request.approved_by = approver
        request.approved_at = datetime.utcnow()

        # Execute the pending action
        for execution in self.executions:
            if execution.execution_id == request.execution_id:
                rule = self.rules.get(execution.rule_id)
                if rule:
                    await self._execute_response(rule, execution.trigger_event)
                    execution.status = "executed"
                break

        await self.logger.log_event(
            category=EventCategory.SYSTEM,
            severity=EventSeverity.INFO,
            source="auto_response",
            action="approval_granted",
            description=f"Approval granted by {approver}",
            raw_data={
                "request_id": request_id,
                "approved_by": approver,
                "notes": notes
            }
        )

        return True

    async def reject_request(
        self,
        request_id: str,
        rejecter: str,
        reason: str = None
    ) -> bool:
        """Reject a pending approval request."""
        request = self.approval_requests.get(request_id)
        if not request or request.status != ApprovalStatus.PENDING:
            return False

        request.status = ApprovalStatus.REJECTED
        request.rejection_reason = reason

        for execution in self.executions:
            if execution.execution_id == request.execution_id:
                execution.status = "rejected"
                execution.result = reason
                break

        await self.logger.log_event(
            category=EventCategory.SYSTEM,
            severity=EventSeverity.INFO,
            source="auto_response",
            action="approval_rejected",
            description=f"Approval rejected by {rejecter}: {reason}",
            raw_data={
                "request_id": request_id,
                "rejected_by": rejecter,
                "reason": reason
            }
        )

        return True

    async def escalate_request(self, request_id: str) -> bool:
        """Escalate a pending approval to the next level."""
        request = self.approval_requests.get(request_id)
        if not request or request.status != ApprovalStatus.PENDING:
            return False

        rule = self.rules.get(request.rule_id)
        if not rule or not rule.escalation_chain:
            return False

        if request.escalation_level >= len(rule.escalation_chain) - 1:
            return False  # Already at highest level

        request.escalation_level += 1
        request.status = ApprovalStatus.ESCALATED
        request.approvers = [rule.escalation_chain[request.escalation_level]]

        # Extend expiry
        request.expires_at = datetime.utcnow() + timedelta(minutes=rule.approval_timeout_minutes)

        await self.logger.log_event(
            category=EventCategory.SYSTEM,
            severity=EventSeverity.WARNING,
            source="auto_response",
            action="approval_escalated",
            description=f"Approval escalated to level {request.escalation_level}",
            raw_data={"request_id": request_id, "new_approvers": request.approvers}
        )

        return True

    async def check_expired_approvals(self):
        """Check for and handle expired approval requests."""
        expired_count = 0
        for request in self.approval_requests.values():
            if request.status == ApprovalStatus.PENDING and request.is_expired():
                request.status = ApprovalStatus.EXPIRED
                expired_count += 1

                # Try escalation if chain exists
                rule = self.rules.get(request.rule_id)
                if rule and rule.escalation_chain and request.escalation_level < len(rule.escalation_chain) - 1:
                    await self.escalate_request(request.request_id)

        if expired_count > 0:
            logger.info(f"Marked {expired_count} approval requests as expired")

    async def record_rollback_action(
        self,
        execution_id: str,
        action: ResponseAction,
        target: str,
        original_state: Dict
    ) -> RollbackAction:
        """Record an action for potential rollback."""
        rollback = RollbackAction(
            rollback_id=self._generate_rollback_id(),
            execution_id=execution_id,
            action=action,
            target=target,
            original_state=original_state,
            applied_at=datetime.utcnow()
        )

        self.rollback_actions[rollback.rollback_id] = rollback
        return rollback

    async def rollback_action(self, rollback_id: str) -> bool:
        """Rollback a specific action."""
        rollback = self.rollback_actions.get(rollback_id)
        if not rollback or rollback.rolled_back:
            return False

        try:
            if rollback.action == ResponseAction.BLOCK_IP:
                self.unblock_ip(rollback.target)
            elif rollback.action == ResponseAction.DISABLE_USER:
                self.disabled_users.discard(rollback.target)
            elif rollback.action == ResponseAction.ISOLATE_ENDPOINT:
                self.isolated_endpoints.discard(rollback.target)
            elif rollback.action == ResponseAction.QUARANTINE_FILE:
                self.quarantined_files.discard(rollback.target)
            elif rollback.action == ResponseAction.BLOCK_DOMAIN:
                self.blocked_domains.discard(rollback.target)
            elif rollback.action == ResponseAction.RATE_LIMIT:
                self.rate_limited_ips.pop(rollback.target, None)

            rollback.rolled_back = True
            rollback.rolled_back_at = datetime.utcnow()

            await self.logger.log_event(
                category=EventCategory.SYSTEM,
                severity=EventSeverity.INFO,
                source="auto_response",
                action="action_rolled_back",
                description=f"Rolled back {rollback.action.value} on {rollback.target}",
                raw_data={"rollback_id": rollback_id}
            )

            logger.info(f"Rolled back action {rollback_id}: {rollback.action.value} on {rollback.target}")
            return True

        except Exception as e:
            logger.error(f"Rollback failed for {rollback_id}: {e}")
            return False

    async def rollback_execution(self, execution_id: str) -> int:
        """Rollback all actions from an execution."""
        rollback_count = 0
        for rollback in self.rollback_actions.values():
            if rollback.execution_id == execution_id and not rollback.rolled_back:
                if await self.rollback_action(rollback.rollback_id):
                    rollback_count += 1

        return rollback_count

    def detect_rule_conflicts(self) -> List[Dict]:
        """Detect potential conflicts between rules."""
        conflicts = []
        rules_list = list(self.rules.values())

        for i, rule1 in enumerate(rules_list):
            for rule2 in rules_list[i + 1:]:
                if not rule1.enabled or not rule2.enabled:
                    continue

                # Check for conflicting actions on same trigger
                if self._rules_might_conflict(rule1, rule2):
                    conflicts.append({
                        "rule1_id": rule1.rule_id,
                        "rule1_name": rule1.name,
                        "rule2_id": rule2.rule_id,
                        "rule2_name": rule2.name,
                        "conflict_type": self._identify_conflict_type(rule1, rule2),
                        "detected_at": datetime.utcnow().isoformat()
                    })

        self.rule_conflicts = conflicts
        return conflicts

    def _rules_might_conflict(self, rule1: ResponseRule, rule2: ResponseRule) -> bool:
        """Check if two rules might conflict."""
        # Same event type trigger
        if rule1.trigger_conditions.get("event_type") == rule2.trigger_conditions.get("event_type"):
            # Opposing actions
            block_actions = {ResponseAction.BLOCK_IP, ResponseAction.BLOCK_DOMAIN}
            if (set(rule1.actions) & block_actions) and (ResponseAction.SEND_ALERT in rule2.actions and not (set(rule2.actions) & block_actions)):
                return True

            # Same target different actions
            if (ResponseAction.DISABLE_USER in rule1.actions) and (ResponseAction.SEND_ALERT in rule2.actions and ResponseAction.DISABLE_USER not in rule2.actions):
                return True

        return False

    def _identify_conflict_type(self, rule1: ResponseRule, rule2: ResponseRule) -> str:
        """Identify the type of conflict between rules."""
        if rule1.priority == rule2.priority:
            return "priority_conflict"
        if set(rule1.actions) & set(rule2.actions):
            return "action_overlap"
        return "trigger_overlap"

    def create_rule_from_composite(
        self,
        rule_id: str,
        name: str,
        description: str,
        conditions: List[Dict],
        operator: str,
        actions: List[ResponseAction],
        severity_threshold: EventSeverity,
        **kwargs
    ) -> ResponseRule:
        """Create a rule with composite conditions."""
        # Convert condition dicts to RuleCondition objects
        rule_conditions = []
        for cond in conditions:
            if "conditions" in cond:  # Nested composite
                nested_conditions = [RuleCondition(**c) for c in cond["conditions"]]
                rule_conditions.append(CompositeCondition(
                    operator=ConditionOperator(cond["operator"]),
                    conditions=nested_conditions
                ))
            else:
                rule_conditions.append(RuleCondition(**cond))

        composite = CompositeCondition(
            operator=ConditionOperator(operator),
            conditions=rule_conditions
        )

        rule = ResponseRule(
            rule_id=rule_id,
            name=name,
            description=description,
            trigger_conditions={},  # Use composite_conditions instead
            composite_conditions=composite,
            actions=actions,
            severity_threshold=severity_threshold,
            **kwargs
        )

        self.rules[rule_id] = rule
        return rule

    def evaluate_composite_conditions(self, event: Dict, rule: ResponseRule) -> bool:
        """Evaluate composite conditions for a rule."""
        if rule.composite_conditions:
            return rule.composite_conditions.evaluate(event)
        return self._matches_conditions(event, rule)

    def get_pending_approvals(self) -> List[Dict]:
        """Get all pending approval requests."""
        pending = []
        for request in self.approval_requests.values():
            if request.status == ApprovalStatus.PENDING:
                rule = self.rules.get(request.rule_id)
                pending.append({
                    "request_id": request.request_id,
                    "execution_id": request.execution_id,
                    "rule_name": rule.name if rule else "Unknown",
                    "requested_at": request.requested_at.isoformat(),
                    "expires_at": request.expires_at.isoformat() if request.expires_at else None,
                    "approvers": request.approvers,
                    "escalation_level": request.escalation_level
                })
        return pending

    def get_rollback_history(self, limit: int = 50) -> List[Dict]:
        """Get rollback action history."""
        history = []
        for rollback in list(self.rollback_actions.values())[-limit:]:
            history.append({
                "rollback_id": rollback.rollback_id,
                "execution_id": rollback.execution_id,
                "action": rollback.action.value,
                "target": rollback.target,
                "applied_at": rollback.applied_at.isoformat(),
                "rolled_back": rollback.rolled_back,
                "rolled_back_at": rollback.rolled_back_at.isoformat() if rollback.rolled_back_at else None
            })
        return history

    def get_execution_timeline(self, execution_id: str) -> Dict:
        """Get detailed timeline for an execution."""
        execution = None
        for e in self.executions:
            if e.execution_id == execution_id:
                execution = e
                break

        if not execution:
            return {}

        timeline = {
            "execution_id": execution_id,
            "events": []
        }

        # Add execution start
        timeline["events"].append({
            "time": execution.executed_at.isoformat(),
            "event": "execution_started",
            "details": {"rule_id": execution.rule_id}
        })

        # Add approval events
        for request in self.approval_requests.values():
            if request.execution_id == execution_id:
                timeline["events"].append({
                    "time": request.requested_at.isoformat(),
                    "event": "approval_requested",
                    "details": {"request_id": request.request_id}
                })
                if request.approved_at:
                    timeline["events"].append({
                        "time": request.approved_at.isoformat(),
                        "event": "approval_granted",
                        "details": {"approved_by": request.approved_by}
                    })

        # Add rollback events
        for rollback in self.rollback_actions.values():
            if rollback.execution_id == execution_id:
                timeline["events"].append({
                    "time": rollback.applied_at.isoformat(),
                    "event": "action_applied",
                    "details": {"action": rollback.action.value, "target": rollback.target}
                })
                if rollback.rolled_back_at:
                    timeline["events"].append({
                        "time": rollback.rolled_back_at.isoformat(),
                        "event": "action_rolled_back",
                        "details": {"rollback_id": rollback.rollback_id}
                    })

        # Sort by time
        timeline["events"].sort(key=lambda x: x["time"])
        return timeline

"""
WebSocket Manager for CyberDefender Nepal
Handles real-time alert broadcasting to connected clients
"""

import asyncio
import json
from typing import Dict, List, Set, Any, Optional
from datetime import datetime
from fastapi import WebSocket, WebSocketDisconnect
from loguru import logger
from dataclasses import dataclass, asdict
from enum import Enum


class WebSocketMessageType(Enum):
    ALERT = "alert"
    NOTIFICATION = "notification"
    SYSTEM_STATUS = "system_status"
    THREAT_DETECTED = "threat_detected"
    SCAN_COMPLETE = "scan_complete"
    CONNECTION_ACK = "connection_ack"
    HEARTBEAT = "heartbeat"
    VULNERABILITY = "vulnerability"
    NETWORK_EVENT = "network_event"
    ENDPOINT_EVENT = "endpoint_event"
    AUTO_RESPONSE = "auto_response"
    APPROVAL_REQUIRED = "approval_required"
    AI_DETECTION = "ai_detection"
    SUBSCRIPTION_UPDATE = "subscription_update"


class SubscriptionChannel(Enum):
    ALL = "all"
    CRITICAL_ONLY = "critical_only"
    HIGH_AND_ABOVE = "high_and_above"
    NETWORK = "network"
    ENDPOINT = "endpoint"
    VULNERABILITY = "vulnerability"
    AI_DETECTION = "ai_detection"
    AUTO_RESPONSE = "auto_response"
    CUSTOM = "custom"


@dataclass
class WebSocketMessage:
    """WebSocket message structure."""
    type: str
    data: Dict[str, Any]
    timestamp: str = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow().isoformat()

    def to_json(self) -> str:
        return json.dumps(asdict(self))


@dataclass
class SubscriptionFilter:
    """Custom subscription filter."""
    severity_min: Optional[str] = None  # low, medium, high, critical
    source_ips: Optional[List[str]] = None
    alert_types: Optional[List[str]] = None
    keywords: Optional[List[str]] = None


class ConnectionManager:
    """Manages WebSocket connections with subscription support for real-time alerts."""

    def __init__(self):
        # Active connections by user_id
        self.active_connections: Dict[str, List[WebSocket]] = {}
        # All connections (including anonymous)
        self.all_connections: Set[WebSocket] = set()
        # Connection metadata
        self.connection_info: Dict[WebSocket, Dict[str, Any]] = {}
        # Subscriptions per connection
        self.subscriptions: Dict[WebSocket, Set[SubscriptionChannel]] = {}
        # Custom filters per connection
        self.custom_filters: Dict[WebSocket, SubscriptionFilter] = {}
        # Message queue for offline delivery (limited)
        self.message_queue: Dict[str, List[WebSocketMessage]] = {}
        self.max_queue_size = 100
        # Lock for thread safety
        self._lock = asyncio.Lock()
        # Statistics
        self.stats = {
            "messages_sent": 0,
            "messages_filtered": 0,
            "reconnections": 0
        }

    async def connect(
        self,
        websocket: WebSocket,
        user_id: Optional[str] = None,
        user_role: Optional[str] = None
    ):
        """Accept a new WebSocket connection."""
        await websocket.accept()

        is_reconnection = False
        async with self._lock:
            self.all_connections.add(websocket)
            self.connection_info[websocket] = {
                "user_id": user_id,
                "user_role": user_role,
                "connected_at": datetime.utcnow().isoformat(),
                "last_activity": datetime.utcnow().isoformat()
            }

            # Default subscriptions based on role
            default_subs = {SubscriptionChannel.ALL}
            if user_role in ["admin", "super_admin"]:
                default_subs.add(SubscriptionChannel.AUTO_RESPONSE)
            self.subscriptions[websocket] = default_subs

            if user_id:
                if user_id not in self.active_connections:
                    self.active_connections[user_id] = []
                else:
                    is_reconnection = True
                    self.stats["reconnections"] += 1
                self.active_connections[user_id].append(websocket)

        logger.info(f"WebSocket connected: user={user_id}, total connections={len(self.all_connections)}")

        # Send connection acknowledgment
        await self.send_personal_message(
            websocket,
            WebSocketMessage(
                type=WebSocketMessageType.CONNECTION_ACK.value,
                data={
                    "status": "connected",
                    "user_id": user_id,
                    "message": "Connected to CyberDefender Nepal real-time alerts",
                    "subscriptions": [s.value for s in self.subscriptions.get(websocket, set())],
                    "available_channels": [s.value for s in SubscriptionChannel]
                }
            )
        )

        # Deliver queued messages if reconnecting
        if is_reconnection and user_id in self.message_queue:
            await self._deliver_queued_messages(websocket, user_id)

    async def disconnect(self, websocket: WebSocket):
        """Handle WebSocket disconnection."""
        async with self._lock:
            self.all_connections.discard(websocket)
            self.subscriptions.pop(websocket, None)
            self.custom_filters.pop(websocket, None)

            if websocket in self.connection_info:
                user_id = self.connection_info[websocket].get("user_id")
                if user_id and user_id in self.active_connections:
                    self.active_connections[user_id] = [
                        conn for conn in self.active_connections[user_id]
                        if conn != websocket
                    ]
                    if not self.active_connections[user_id]:
                        del self.active_connections[user_id]

                del self.connection_info[websocket]

        logger.info(f"WebSocket disconnected, remaining connections={len(self.all_connections)}")

    async def subscribe(
        self,
        websocket: WebSocket,
        channels: List[str],
        custom_filter: Optional[Dict] = None
    ):
        """Subscribe a connection to specific channels."""
        async with self._lock:
            if websocket not in self.subscriptions:
                self.subscriptions[websocket] = set()

            for channel in channels:
                try:
                    sub_channel = SubscriptionChannel(channel)
                    self.subscriptions[websocket].add(sub_channel)
                except ValueError:
                    logger.warning(f"Unknown subscription channel: {channel}")

            if custom_filter:
                self.custom_filters[websocket] = SubscriptionFilter(
                    severity_min=custom_filter.get("severity_min"),
                    source_ips=custom_filter.get("source_ips"),
                    alert_types=custom_filter.get("alert_types"),
                    keywords=custom_filter.get("keywords")
                )

        # Notify client of subscription update
        await self.send_personal_message(
            websocket,
            WebSocketMessage(
                type=WebSocketMessageType.SUBSCRIPTION_UPDATE.value,
                data={
                    "action": "subscribed",
                    "channels": [s.value for s in self.subscriptions.get(websocket, set())],
                    "custom_filter": custom_filter
                }
            )
        )

    async def unsubscribe(self, websocket: WebSocket, channels: List[str]):
        """Unsubscribe a connection from specific channels."""
        async with self._lock:
            if websocket in self.subscriptions:
                for channel in channels:
                    try:
                        sub_channel = SubscriptionChannel(channel)
                        self.subscriptions[websocket].discard(sub_channel)
                    except ValueError:
                        pass

        await self.send_personal_message(
            websocket,
            WebSocketMessage(
                type=WebSocketMessageType.SUBSCRIPTION_UPDATE.value,
                data={
                    "action": "unsubscribed",
                    "channels": [s.value for s in self.subscriptions.get(websocket, set())]
                }
            )
        )

    def _should_receive_message(
        self,
        websocket: WebSocket,
        message: WebSocketMessage,
        channel: Optional[SubscriptionChannel] = None
    ) -> bool:
        """Check if a connection should receive a message based on subscriptions and filters."""
        subs = self.subscriptions.get(websocket, set())

        # Check channel subscription
        if SubscriptionChannel.ALL in subs:
            pass  # Receives everything
        elif channel and channel not in subs:
            return False

        # Check severity filter
        if SubscriptionChannel.CRITICAL_ONLY in subs:
            severity = message.data.get("severity", "").lower()
            if severity != "critical":
                return False

        if SubscriptionChannel.HIGH_AND_ABOVE in subs:
            severity = message.data.get("severity", "").lower()
            if severity not in ["critical", "high"]:
                return False

        # Check custom filter
        custom_filter = self.custom_filters.get(websocket)
        if custom_filter:
            if not self._passes_custom_filter(message, custom_filter):
                return False

        return True

    def _passes_custom_filter(self, message: WebSocketMessage, filter: SubscriptionFilter) -> bool:
        """Check if a message passes custom filters."""
        data = message.data

        # Severity filter
        if filter.severity_min:
            severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            msg_severity = data.get("severity", "low").lower()
            if severity_order.get(msg_severity, 0) < severity_order.get(filter.severity_min, 0):
                return False

        # Source IP filter
        if filter.source_ips:
            source_ip = data.get("source_ip")
            if source_ip and source_ip not in filter.source_ips:
                return False

        # Alert type filter
        if filter.alert_types:
            alert_type = data.get("type") or data.get("alert_type")
            if alert_type and alert_type not in filter.alert_types:
                return False

        # Keyword filter
        if filter.keywords:
            message_str = json.dumps(data).lower()
            if not any(kw.lower() in message_str for kw in filter.keywords):
                return False

        return True

    async def _deliver_queued_messages(self, websocket: WebSocket, user_id: str):
        """Deliver queued messages to a reconnected user."""
        if user_id not in self.message_queue:
            return

        messages = self.message_queue.pop(user_id, [])
        for message in messages:
            try:
                await websocket.send_text(message.to_json())
            except Exception:
                break

    def _queue_message_for_user(self, user_id: str, message: WebSocketMessage):
        """Queue a message for offline user delivery."""
        if user_id not in self.message_queue:
            self.message_queue[user_id] = []

        if len(self.message_queue[user_id]) < self.max_queue_size:
            self.message_queue[user_id].append(message)

    async def send_personal_message(self, websocket: WebSocket, message: WebSocketMessage):
        """Send a message to a specific WebSocket."""
        try:
            await websocket.send_text(message.to_json())
        except Exception as e:
            logger.error(f"Error sending personal message: {e}")
            await self.disconnect(websocket)

    async def send_to_user(self, user_id: str, message: WebSocketMessage):
        """Send a message to all connections for a specific user."""
        if user_id in self.active_connections:
            disconnected = []
            for websocket in self.active_connections[user_id]:
                try:
                    await websocket.send_text(message.to_json())
                except Exception:
                    disconnected.append(websocket)

            # Clean up disconnected sockets
            for ws in disconnected:
                await self.disconnect(ws)

    async def broadcast(
        self,
        message: WebSocketMessage,
        min_role: Optional[str] = None,
        channel: Optional[SubscriptionChannel] = None
    ):
        """Broadcast a message to all connected clients with subscription filtering."""
        role_priority = {"viewer": 0, "analyst": 1, "admin": 2, "super_admin": 3}
        min_priority = role_priority.get(min_role, 0) if min_role else 0

        disconnected = []
        sent_count = 0
        filtered_count = 0

        for websocket in list(self.all_connections):
            try:
                # Check role requirement
                if min_role:
                    info = self.connection_info.get(websocket, {})
                    user_role = info.get("user_role", "viewer")
                    if role_priority.get(user_role, 0) < min_priority:
                        filtered_count += 1
                        continue

                # Check subscription filters
                if not self._should_receive_message(websocket, message, channel):
                    filtered_count += 1
                    self.stats["messages_filtered"] += 1
                    continue

                await websocket.send_text(message.to_json())
                sent_count += 1
                self.stats["messages_sent"] += 1
            except Exception:
                disconnected.append(websocket)

        # Clean up disconnected sockets
        for ws in disconnected:
            await self.disconnect(ws)

        logger.debug(f"Broadcast: sent={sent_count}, filtered={filtered_count}, disconnected={len(disconnected)}")

    async def broadcast_alert(self, alert_data: Dict[str, Any]):
        """Broadcast a security alert to all clients."""
        message = WebSocketMessage(
            type=WebSocketMessageType.ALERT.value,
            data=alert_data
        )
        await self.broadcast(message)

    async def broadcast_threat(self, threat_data: Dict[str, Any]):
        """Broadcast a threat detection to all clients."""
        message = WebSocketMessage(
            type=WebSocketMessageType.THREAT_DETECTED.value,
            data=threat_data
        )
        await self.broadcast(message)

    async def broadcast_system_status(self, status_data: Dict[str, Any]):
        """Broadcast system status update."""
        message = WebSocketMessage(
            type=WebSocketMessageType.SYSTEM_STATUS.value,
            data=status_data
        )
        await self.broadcast(message)

    async def broadcast_scan_complete(self, scan_data: Dict[str, Any]):
        """Broadcast scan completion notification."""
        message = WebSocketMessage(
            type=WebSocketMessageType.SCAN_COMPLETE.value,
            data=scan_data
        )
        await self.broadcast(message)

    def get_connection_count(self) -> int:
        """Get total number of active connections."""
        return len(self.all_connections)

    def get_user_connections(self, user_id: str) -> int:
        """Get number of connections for a specific user."""
        return len(self.active_connections.get(user_id, []))

    async def broadcast_approval_required(self, approval_data: Dict[str, Any]):
        """Broadcast approval request to admins."""
        message = WebSocketMessage(
            type=WebSocketMessageType.APPROVAL_REQUIRED.value,
            data=approval_data
        )
        await self.broadcast(message, min_role="admin", channel=SubscriptionChannel.AUTO_RESPONSE)

    async def broadcast_auto_response(self, response_data: Dict[str, Any]):
        """Broadcast auto-response action."""
        message = WebSocketMessage(
            type=WebSocketMessageType.AUTO_RESPONSE.value,
            data=response_data
        )
        await self.broadcast(message, channel=SubscriptionChannel.AUTO_RESPONSE)

    async def broadcast_ai_detection(self, detection_data: Dict[str, Any]):
        """Broadcast AI detection result."""
        message = WebSocketMessage(
            type=WebSocketMessageType.AI_DETECTION.value,
            data=detection_data
        )
        await self.broadcast(message, channel=SubscriptionChannel.AI_DETECTION)

    async def broadcast_network_event(self, event_data: Dict[str, Any]):
        """Broadcast network event."""
        message = WebSocketMessage(
            type=WebSocketMessageType.NETWORK_EVENT.value,
            data=event_data
        )
        await self.broadcast(message, channel=SubscriptionChannel.NETWORK)

    async def broadcast_endpoint_event(self, event_data: Dict[str, Any]):
        """Broadcast endpoint event."""
        message = WebSocketMessage(
            type=WebSocketMessageType.ENDPOINT_EVENT.value,
            data=event_data
        )
        await self.broadcast(message, channel=SubscriptionChannel.ENDPOINT)

    async def broadcast_vulnerability(self, vuln_data: Dict[str, Any]):
        """Broadcast vulnerability detection."""
        message = WebSocketMessage(
            type=WebSocketMessageType.VULNERABILITY.value,
            data=vuln_data
        )
        await self.broadcast(message, channel=SubscriptionChannel.VULNERABILITY)

    async def handle_client_message(self, websocket: WebSocket, message: Dict):
        """Handle incoming message from client."""
        msg_type = message.get("type")

        if msg_type == "subscribe":
            channels = message.get("channels", [])
            custom_filter = message.get("filter")
            await self.subscribe(websocket, channels, custom_filter)

        elif msg_type == "unsubscribe":
            channels = message.get("channels", [])
            await self.unsubscribe(websocket, channels)

        elif msg_type == "ping":
            await self.send_personal_message(
                websocket,
                WebSocketMessage(type="pong", data={"timestamp": datetime.utcnow().isoformat()})
            )

        elif msg_type == "get_subscriptions":
            subs = self.subscriptions.get(websocket, set())
            await self.send_personal_message(
                websocket,
                WebSocketMessage(
                    type="subscriptions",
                    data={"channels": [s.value for s in subs]}
                )
            )

    def get_stats(self) -> Dict[str, Any]:
        """Get connection statistics."""
        subscription_counts = {}
        for ws_subs in self.subscriptions.values():
            for sub in ws_subs:
                subscription_counts[sub.value] = subscription_counts.get(sub.value, 0) + 1

        return {
            "total_connections": len(self.all_connections),
            "unique_users": len(self.active_connections),
            "connections_by_user": {
                user_id: len(conns)
                for user_id, conns in self.active_connections.items()
            },
            "subscription_counts": subscription_counts,
            "queued_messages": sum(len(q) for q in self.message_queue.values()),
            "messages_sent": self.stats["messages_sent"],
            "messages_filtered": self.stats["messages_filtered"],
            "reconnections": self.stats["reconnections"]
        }


# Global connection manager instance
ws_manager = ConnectionManager()


async def heartbeat_task():
    """Send periodic heartbeat to all connections."""
    while True:
        try:
            await asyncio.sleep(30)  # Every 30 seconds
            if ws_manager.get_connection_count() > 0:
                message = WebSocketMessage(
                    type=WebSocketMessageType.HEARTBEAT.value,
                    data={"status": "alive", "connections": ws_manager.get_connection_count()}
                )
                await ws_manager.broadcast(message)
        except Exception as e:
            logger.error(f"Heartbeat error: {e}")

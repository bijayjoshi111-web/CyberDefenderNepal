import { useState, useEffect, useCallback, useRef } from 'react';
import {
  Bell,
  X,
  AlertTriangle,
  Shield,
  Activity,
  Network,
  Server,
  Bug,
  Zap,
  CheckCircle,
  Info,
  ChevronDown,
  ChevronUp,
  Settings,
  Volume2,
  VolumeX,
  Trash2,
  ExternalLink,
} from 'lucide-react';
import { useAuth, getAccessToken } from '../contexts/AuthContext';

interface Notification {
  id: string;
  type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  title: string;
  message: string;
  timestamp: string;
  read: boolean;
  data?: Record<string, any>;
}

interface WebSocketMessage {
  type: string;
  data: Record<string, any>;
  timestamp: string;
}

interface SubscriptionPreferences {
  channels: string[];
  severityFilter: string;
  soundEnabled: boolean;
}

const NOTIFICATION_ICONS: Record<string, React.ReactNode> = {
  alert: <AlertTriangle className="w-5 h-5" />,
  threat_detected: <Shield className="w-5 h-5" />,
  system_status: <Activity className="w-5 h-5" />,
  network_event: <Network className="w-5 h-5" />,
  endpoint_event: <Server className="w-5 h-5" />,
  vulnerability: <Bug className="w-5 h-5" />,
  auto_response: <Zap className="w-5 h-5" />,
  approval_required: <CheckCircle className="w-5 h-5" />,
  ai_detection: <Activity className="w-5 h-5" />,
  scan_complete: <CheckCircle className="w-5 h-5" />,
};

const SEVERITY_COLORS: Record<string, string> = {
  low: 'text-green-400 bg-green-500/20',
  medium: 'text-yellow-400 bg-yellow-500/20',
  high: 'text-orange-400 bg-orange-500/20',
  critical: 'text-red-400 bg-red-500/20',
};

const AVAILABLE_CHANNELS = [
  { id: 'all', label: 'All Notifications' },
  { id: 'critical_only', label: 'Critical Only' },
  { id: 'high_and_above', label: 'High & Above' },
  { id: 'network', label: 'Network Events' },
  { id: 'endpoint', label: 'Endpoint Events' },
  { id: 'vulnerability', label: 'Vulnerabilities' },
  { id: 'ai_detection', label: 'AI Detections' },
  { id: 'auto_response', label: 'Auto Response' },
];

export default function RealTimeNotifications() {
  const { user } = useAuth();
  const [isOpen, setIsOpen] = useState(false);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [showSettings, setShowSettings] = useState(false);
  const [isConnected, setIsConnected] = useState(false);
  const [preferences, setPreferences] = useState<SubscriptionPreferences>({
    channels: ['all'],
    severityFilter: 'all',
    soundEnabled: true,
  });

  const wsRef = useRef<WebSocket | null>(null);
  const notificationSoundRef = useRef<HTMLAudioElement | null>(null);
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const unreadCount = notifications.filter((n) => !n.read).length;

  // Initialize audio
  useEffect(() => {
    notificationSoundRef.current = new Audio('/notification.mp3');
  }, []);

  // Connect to WebSocket
  const connectWebSocket = useCallback(() => {
    const token = getAccessToken();
    if (!user || !token) return;

    const wsUrl = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws?token=${token}`;

    try {
      wsRef.current = new WebSocket(wsUrl);

      wsRef.current.onopen = () => {
        setIsConnected(true);
        console.log('WebSocket connected');

        // Subscribe to channels based on preferences
        if (wsRef.current?.readyState === WebSocket.OPEN) {
          wsRef.current.send(JSON.stringify({
            type: 'subscribe',
            channels: preferences.channels,
            filter: preferences.severityFilter !== 'all' ? { severity_min: preferences.severityFilter } : undefined,
          }));
        }
      };

      wsRef.current.onmessage = (event) => {
        try {
          const message: WebSocketMessage = JSON.parse(event.data);
          handleWebSocketMessage(message);
        } catch (e) {
          console.error('Failed to parse WebSocket message:', e);
        }
      };

      wsRef.current.onclose = () => {
        setIsConnected(false);
        console.log('WebSocket disconnected');

        // Attempt reconnection
        reconnectTimeoutRef.current = setTimeout(() => {
          connectWebSocket();
        }, 5000);
      };

      wsRef.current.onerror = (error) => {
        console.error('WebSocket error:', error);
      };
    } catch (error) {
      console.error('Failed to connect WebSocket:', error);
    }
  }, [user, preferences.channels, preferences.severityFilter]);

  // Handle incoming WebSocket messages
  const handleWebSocketMessage = useCallback((message: WebSocketMessage) => {
    if (message.type === 'heartbeat' || message.type === 'connection_ack' || message.type === 'subscription_update') {
      return;
    }

    const notification: Notification = {
      id: `${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      type: message.type,
      severity: message.data.severity || 'medium',
      title: getNotificationTitle(message),
      message: getNotificationMessage(message),
      timestamp: message.timestamp || new Date().toISOString(),
      read: false,
      data: message.data,
    };

    setNotifications((prev) => [notification, ...prev].slice(0, 100));

    // Play sound for high/critical alerts
    if (
      preferences.soundEnabled &&
      (notification.severity === 'high' || notification.severity === 'critical') &&
      notificationSoundRef.current
    ) {
      notificationSoundRef.current.play().catch(() => {});
    }

    // Show browser notification if permitted
    if (Notification.permission === 'granted' && (notification.severity === 'high' || notification.severity === 'critical')) {
      new Notification(notification.title, {
        body: notification.message,
        icon: '/favicon.ico',
      });
    }
  }, [preferences.soundEnabled]);

  const getNotificationTitle = (message: WebSocketMessage): string => {
    const titles: Record<string, string> = {
      alert: 'Security Alert',
      threat_detected: 'Threat Detected',
      system_status: 'System Status Update',
      network_event: 'Network Event',
      endpoint_event: 'Endpoint Event',
      vulnerability: 'Vulnerability Found',
      auto_response: 'Auto Response Action',
      approval_required: 'Approval Required',
      ai_detection: 'AI Detection',
      scan_complete: 'Scan Complete',
    };
    return message.data.title || titles[message.type] || 'Notification';
  };

  const getNotificationMessage = (message: WebSocketMessage): string => {
    if (message.data.message) return message.data.message;
    if (message.data.description) return message.data.description;

    switch (message.type) {
      case 'alert':
        return `${message.data.alert_type || 'Alert'}: ${message.data.source_ip || 'Unknown source'}`;
      case 'threat_detected':
        return `Threat level: ${message.data.severity || 'Unknown'}`;
      case 'vulnerability':
        return `${message.data.cve_id || 'Vulnerability'} - ${message.data.severity || 'Unknown severity'}`;
      case 'auto_response':
        return `Action: ${message.data.action || 'Unknown action'}`;
      default:
        return JSON.stringify(message.data).substring(0, 100);
    }
  };

  // Connect on mount
  useEffect(() => {
    connectWebSocket();

    // Request notification permission
    if (Notification.permission === 'default') {
      Notification.requestPermission();
    }

    return () => {
      if (wsRef.current) {
        wsRef.current.close();
      }
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }
    };
  }, [connectWebSocket]);

  // Update subscriptions when preferences change
  useEffect(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({
        type: 'subscribe',
        channels: preferences.channels,
        filter: preferences.severityFilter !== 'all' ? { severity_min: preferences.severityFilter } : undefined,
      }));
    }
  }, [preferences.channels, preferences.severityFilter]);

  const markAsRead = (id: string) => {
    setNotifications((prev) =>
      prev.map((n) => (n.id === id ? { ...n, read: true } : n))
    );
  };

  const markAllAsRead = () => {
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
  };

  const clearAll = () => {
    setNotifications([]);
  };

  const toggleChannel = (channelId: string) => {
    setPreferences((prev) => {
      if (channelId === 'all') {
        return { ...prev, channels: ['all'] };
      }
      const newChannels = prev.channels.filter((c) => c !== 'all');
      if (newChannels.includes(channelId)) {
        return { ...prev, channels: newChannels.filter((c) => c !== channelId) };
      }
      return { ...prev, channels: [...newChannels, channelId] };
    });
  };

  return (
    <div className="relative">
      {/* Notification Bell */}
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="relative p-2 text-secondary hover:text-primary transition-colors"
      >
        <Bell className="w-6 h-6" />
        {unreadCount > 0 && (
          <span className="absolute -top-1 -right-1 bg-red-500 text-white text-xs rounded-full w-5 h-5 flex items-center justify-center">
            {unreadCount > 99 ? '99+' : unreadCount}
          </span>
        )}
        <span
          className={`absolute bottom-0 right-0 w-2 h-2 rounded-full ${
            isConnected ? 'bg-green-400' : 'bg-red-400'
          }`}
        />
      </button>

      {/* Notification Panel */}
      {isOpen && (
        <div className="absolute right-0 top-12 w-96 bg-secondary border border-slate-700 rounded-lg shadow-xl z-50">
          {/* Header */}
          <div className="p-4 border-b border-slate-700">
            <div className="flex items-center justify-between">
              <h3 className="text-primary font-semibold flex items-center gap-2">
                <Bell className="w-5 h-5" />
                Notifications
              </h3>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setShowSettings(!showSettings)}
                  className="p-1 text-secondary hover:text-primary"
                  title="Settings"
                >
                  <Settings className="w-4 h-4" />
                </button>
                <button
                  onClick={() => setIsOpen(false)}
                  className="p-1 text-secondary hover:text-primary"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Connection Status */}
            <div className="flex items-center gap-2 mt-2 text-xs">
              <span className={`w-2 h-2 rounded-full ${isConnected ? 'bg-green-400' : 'bg-red-400'}`} />
              <span className="text-secondary">
                {isConnected ? 'Connected' : 'Disconnected'}
              </span>
            </div>
          </div>

          {/* Settings Panel */}
          {showSettings && (
            <div className="p-4 border-b border-slate-700 bg-tertiary">
              <h4 className="text-sm font-medium text-primary mb-3">Subscription Settings</h4>

              {/* Sound Toggle */}
              <div className="flex items-center justify-between mb-4">
                <span className="text-sm text-secondary">Sound Alerts</span>
                <button
                  onClick={() => setPreferences((p) => ({ ...p, soundEnabled: !p.soundEnabled }))}
                  className={`p-1 rounded ${preferences.soundEnabled ? 'text-green-400' : 'text-secondary'}`}
                >
                  {preferences.soundEnabled ? <Volume2 className="w-4 h-4" /> : <VolumeX className="w-4 h-4" />}
                </button>
              </div>

              {/* Severity Filter */}
              <div className="mb-4">
                <label className="block text-sm text-secondary mb-2">Minimum Severity</label>
                <select
                  value={preferences.severityFilter}
                  onChange={(e) => setPreferences((p) => ({ ...p, severityFilter: e.target.value }))}
                  className="input-field w-full text-sm"
                >
                  <option value="all">All Severities</option>
                  <option value="low">Low and above</option>
                  <option value="medium">Medium and above</option>
                  <option value="high">High and above</option>
                  <option value="critical">Critical only</option>
                </select>
              </div>

              {/* Channel Selection */}
              <div>
                <label className="block text-sm text-secondary mb-2">Channels</label>
                <div className="flex flex-wrap gap-2">
                  {AVAILABLE_CHANNELS.map((channel) => (
                    <button
                      key={channel.id}
                      onClick={() => toggleChannel(channel.id)}
                      className={`px-2 py-1 rounded text-xs ${
                        preferences.channels.includes(channel.id)
                          ? 'bg-blue-500/30 text-blue-400'
                          : 'bg-slate-600 text-secondary'
                      }`}
                    >
                      {channel.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Actions */}
          <div className="p-2 border-b border-slate-700 flex justify-between">
            <button
              onClick={markAllAsRead}
              className="text-xs text-blue-400 hover:text-blue-300"
            >
              Mark all as read
            </button>
            <button
              onClick={clearAll}
              className="text-xs text-red-400 hover:text-red-300 flex items-center gap-1"
            >
              <Trash2 className="w-3 h-3" />
              Clear all
            </button>
          </div>

          {/* Notifications List */}
          <div className="max-h-96 overflow-y-auto">
            {notifications.length === 0 ? (
              <div className="p-8 text-center text-secondary">
                <Bell className="w-8 h-8 mx-auto mb-2 opacity-50" />
                <p>No notifications</p>
              </div>
            ) : (
              notifications.map((notification) => (
                <NotificationItem
                  key={notification.id}
                  notification={notification}
                  onRead={() => markAsRead(notification.id)}
                />
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function NotificationItem({
  notification,
  onRead,
}: {
  notification: Notification;
  onRead: () => void;
}) {
  const [isExpanded, setIsExpanded] = useState(false);

  const handleClick = () => {
    if (!notification.read) {
      onRead();
    }
    setIsExpanded(!isExpanded);
  };

  const icon = NOTIFICATION_ICONS[notification.type] || <Info className="w-5 h-5" />;
  const severityClass = SEVERITY_COLORS[notification.severity] || SEVERITY_COLORS.medium;

  return (
    <div
      onClick={handleClick}
      className={`p-3 border-b border-slate-700 hover:bg-tertiary cursor-pointer transition-colors ${
        !notification.read ? 'bg-slate-800/50' : ''
      }`}
    >
      <div className="flex items-start gap-3">
        <div className={`p-2 rounded-lg ${severityClass}`}>
          {icon}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium text-primary truncate">
              {notification.title}
            </span>
            {!notification.read && (
              <span className="w-2 h-2 bg-blue-400 rounded-full flex-shrink-0" />
            )}
          </div>
          <p className="text-xs text-secondary mt-1 line-clamp-2">
            {notification.message}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {new Date(notification.timestamp).toLocaleTimeString()}
          </p>
        </div>
        {isExpanded ? (
          <ChevronUp className="w-4 h-4 text-secondary" />
        ) : (
          <ChevronDown className="w-4 h-4 text-secondary" />
        )}
      </div>

      {isExpanded && notification.data && (
        <div className="mt-3 p-2 bg-tertiary rounded text-xs">
          <pre className="text-secondary overflow-x-auto">
            {JSON.stringify(notification.data, null, 2)}
          </pre>
          {notification.data.source_ip && (
            <a
              href={`/alerts?ip=${notification.data.source_ip}`}
              className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 mt-2"
              onClick={(e) => e.stopPropagation()}
            >
              View details <ExternalLink className="w-3 h-3" />
            </a>
          )}
        </div>
      )}
    </div>
  );
}

// Export a hook for using notifications elsewhere
export function useNotifications() {
  const [notifications, setNotifications] = useState<Notification[]>([]);

  const addNotification = useCallback((notification: Omit<Notification, 'id' | 'timestamp' | 'read'>) => {
    const newNotification: Notification = {
      ...notification,
      id: `${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date().toISOString(),
      read: false,
    };
    setNotifications((prev) => [newNotification, ...prev].slice(0, 100));
  }, []);

  return { notifications, addNotification };
}

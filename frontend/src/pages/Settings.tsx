import { useState, useEffect } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Settings as SettingsIcon,
  Bell,
  Shield,
  Network,
  Database,
  User,
  Mail,
  Key,
  Save,
  Loader2,
  CheckCircle,
  AlertCircle,
  UserPlus,
  Send,
  MessageSquare,
} from 'lucide-react';
import { getSettings, updateSettingsBulk, getUsers, updateUserRole, updateUserStatus, testNotifications } from '../services/api';
import { useTheme } from '../contexts/ThemeContext';
import { useAuth } from '../contexts/AuthContext';

export default function Settings() {
  const [activeTab, setActiveTab] = useState('general');

  const tabs = [
    { id: 'general', label: 'General', icon: SettingsIcon },
    { id: 'alerts', label: 'Alerts', icon: Bell },
    { id: 'network', label: 'Network', icon: Network },
    { id: 'security', label: 'Security', icon: Shield },
    { id: 'integrations', label: 'Integrations', icon: Database },
    { id: 'users', label: 'Users', icon: User },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-primary">Settings</h1>
        <p className="text-secondary mt-1">
          Configure system settings and preferences
        </p>
      </div>

      <div className="flex gap-6">
        {/* Sidebar */}
        <div className="w-64 flex-shrink-0">
          <nav className="space-y-1">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg text-left transition-colors ${
                  activeTab === tab.id
                    ? 'bg-blue-500/20 text-blue-400'
                    : 'text-secondary hover:bg-tertiary hover:text-primary'
                }`}
              >
                <tab.icon className="w-5 h-5" />
                {tab.label}
              </button>
            ))}
          </nav>
        </div>

        {/* Content */}
        <div className="flex-1">
          {activeTab === 'general' && <GeneralSettings />}
          {activeTab === 'alerts' && <AlertSettings />}
          {activeTab === 'network' && <NetworkSettings />}
          {activeTab === 'security' && <SecuritySettings />}
          {activeTab === 'integrations' && <IntegrationSettings />}
          {activeTab === 'users' && <UserSettings />}
        </div>
      </div>
    </div>
  );
}

function GeneralSettings() {
  const { toggleTheme, isDark } = useTheme();
  const queryClient = useQueryClient();
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');

  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });

  const [formData, setFormData] = useState({
    organization_name: 'Government of Nepal - Cybersecurity Division',
    timezone: 'Asia/Kathmandu',
    language: 'en',
  });

  useEffect(() => {
    if (settings) {
      setFormData({
        organization_name: settings.organization_name || 'Government of Nepal - Cybersecurity Division',
        timezone: settings.timezone || 'Asia/Kathmandu',
        language: settings.language || 'en',
      });
    }
  }, [settings]);

  const mutation = useMutation({
    mutationFn: updateSettingsBulk,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setSaveStatus('saved');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
    onError: () => {
      setSaveStatus('error');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
  });

  const handleSave = () => {
    setSaveStatus('saving');
    mutation.mutate(formData);
  };

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="text-lg font-semibold text-primary">General Settings</h3>
      </div>
      <div className="card-body space-y-6">
        <div>
          <label className="block text-sm text-secondary mb-2">Organization Name</label>
          <input
            type="text"
            value={formData.organization_name}
            onChange={(e) => setFormData({ ...formData, organization_name: e.target.value })}
            className="input-field w-full"
          />
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Time Zone</label>
          <select
            value={formData.timezone}
            onChange={(e) => setFormData({ ...formData, timezone: e.target.value })}
            className="input-field w-full"
          >
            <option value="Asia/Kathmandu">Asia/Kathmandu (UTC+5:45)</option>
            <option value="UTC">UTC</option>
            <option value="Asia/Kolkata">Asia/Kolkata (UTC+5:30)</option>
          </select>
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Language</label>
          <select
            value={formData.language}
            onChange={(e) => setFormData({ ...formData, language: e.target.value })}
            className="input-field w-full"
          >
            <option value="en">English</option>
            <option value="ne">Nepali</option>
          </select>
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">Dark Mode</p>
            <p className="text-sm text-secondary">Enable dark theme for the dashboard</p>
          </div>
          <Toggle checked={isDark} onChange={toggleTheme} />
        </div>
        <div className="pt-4 flex items-center gap-4">
          <button onClick={handleSave} className="btn btn-primary flex items-center gap-2">
            {saveStatus === 'saving' ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : saveStatus === 'saved' ? (
              <CheckCircle className="w-4 h-4" />
            ) : saveStatus === 'error' ? (
              <AlertCircle className="w-4 h-4" />
            ) : (
              <Save className="w-4 h-4" />
            )}
            {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'Saved!' : 'Save Changes'}
          </button>
        </div>
      </div>
    </div>
  );
}

function AlertSettings() {
  const queryClient = useQueryClient();
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');

  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });

  const [formData, setFormData] = useState({
    alert_email_enabled: true,
    alert_email_recipients: '',
    alert_sms_enabled: false,
    alert_severity_threshold: 'high',
    slack_webhook_url: '',
  });

  useEffect(() => {
    if (settings) {
      setFormData({
        alert_email_enabled: settings.alert_email_enabled ?? true,
        alert_email_recipients: settings.alert_email_recipients || '',
        alert_sms_enabled: settings.alert_sms_enabled ?? false,
        alert_severity_threshold: settings.alert_severity_threshold || 'high',
        slack_webhook_url: settings.slack_webhook_url || '',
      });
    }
  }, [settings]);

  const mutation = useMutation({
    mutationFn: updateSettingsBulk,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setSaveStatus('saved');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
    onError: () => {
      setSaveStatus('error');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
  });

  const handleSave = () => {
    setSaveStatus('saving');
    mutation.mutate(formData);
  };

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="text-lg font-semibold text-primary">Alert Configuration</h3>
      </div>
      <div className="card-body space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">Email Notifications</p>
            <p className="text-sm text-secondary">Send alerts via email</p>
          </div>
          <Toggle
            checked={formData.alert_email_enabled}
            onChange={() => setFormData({ ...formData, alert_email_enabled: !formData.alert_email_enabled })}
          />
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Email Recipients</label>
          <input
            type="text"
            value={formData.alert_email_recipients}
            onChange={(e) => setFormData({ ...formData, alert_email_recipients: e.target.value })}
            placeholder="admin@gov.np, security@gov.np"
            className="input-field w-full"
          />
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">SMS Notifications</p>
            <p className="text-sm text-secondary">Send critical alerts via SMS</p>
          </div>
          <Toggle
            checked={formData.alert_sms_enabled}
            onChange={() => setFormData({ ...formData, alert_sms_enabled: !formData.alert_sms_enabled })}
          />
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Alert Severity Threshold</label>
          <select
            value={formData.alert_severity_threshold}
            onChange={(e) => setFormData({ ...formData, alert_severity_threshold: e.target.value })}
            className="input-field w-full"
          >
            <option value="all">All Alerts</option>
            <option value="medium">Medium and Above</option>
            <option value="high">High and Above</option>
            <option value="critical">Critical Only</option>
          </select>
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Slack Webhook URL</label>
          <input
            type="text"
            value={formData.slack_webhook_url}
            onChange={(e) => setFormData({ ...formData, slack_webhook_url: e.target.value })}
            placeholder="https://hooks.slack.com/services/..."
            className="input-field w-full"
          />
        </div>
        <div className="pt-4">
          <button onClick={handleSave} className="btn btn-primary flex items-center gap-2">
            {saveStatus === 'saving' ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'Saved!' : 'Save Changes'}
          </button>
        </div>
      </div>
    </div>
  );
}

function NetworkSettings() {
  const queryClient = useQueryClient();
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');

  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });

  const [formData, setFormData] = useState({
    monitored_networks: '192.168.0.0/24\n10.0.0.0/8\n172.16.0.0/12',
    scan_interval: 60,
    deep_packet_inspection: false,
    port_scan_detection: true,
  });

  useEffect(() => {
    if (settings) {
      setFormData({
        monitored_networks: settings.monitored_networks || '192.168.0.0/24\n10.0.0.0/8\n172.16.0.0/12',
        scan_interval: settings.scan_interval || 60,
        deep_packet_inspection: settings.deep_packet_inspection ?? false,
        port_scan_detection: settings.port_scan_detection ?? true,
      });
    }
  }, [settings]);

  const mutation = useMutation({
    mutationFn: updateSettingsBulk,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setSaveStatus('saved');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
    onError: () => {
      setSaveStatus('error');
    },
  });

  const handleSave = () => {
    setSaveStatus('saving');
    mutation.mutate(formData);
  };

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="text-lg font-semibold text-primary">Network Monitoring</h3>
      </div>
      <div className="card-body space-y-6">
        <div>
          <label className="block text-sm text-secondary mb-2">Monitored Networks (CIDR)</label>
          <textarea
            value={formData.monitored_networks}
            onChange={(e) => setFormData({ ...formData, monitored_networks: e.target.value })}
            rows={4}
            className="input-field w-full font-mono text-sm"
          />
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Scan Interval (seconds)</label>
          <input
            type="number"
            value={formData.scan_interval}
            onChange={(e) => setFormData({ ...formData, scan_interval: parseInt(e.target.value) || 60 })}
            className="input-field w-full"
          />
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">Deep Packet Inspection</p>
            <p className="text-sm text-secondary">Enable DPI for traffic analysis</p>
          </div>
          <Toggle
            checked={formData.deep_packet_inspection}
            onChange={() => setFormData({ ...formData, deep_packet_inspection: !formData.deep_packet_inspection })}
          />
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">Port Scan Detection</p>
            <p className="text-sm text-secondary">Alert on port scanning activity</p>
          </div>
          <Toggle
            checked={formData.port_scan_detection}
            onChange={() => setFormData({ ...formData, port_scan_detection: !formData.port_scan_detection })}
          />
        </div>
        <div className="pt-4">
          <button onClick={handleSave} className="btn btn-primary flex items-center gap-2">
            {saveStatus === 'saving' ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'Saved!' : 'Save Changes'}
          </button>
        </div>
      </div>
    </div>
  );
}

function SecuritySettings() {
  const queryClient = useQueryClient();
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');

  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });

  const [formData, setFormData] = useState({
    two_factor_required: true,
    session_timeout: 30,
    password_policy: 'strong',
    auto_block_malicious_ips: true,
    api_rate_limiting: true,
  });

  useEffect(() => {
    if (settings) {
      setFormData({
        two_factor_required: settings.two_factor_required ?? true,
        session_timeout: settings.session_timeout || 30,
        password_policy: settings.password_policy || 'strong',
        auto_block_malicious_ips: settings.auto_block_malicious_ips ?? true,
        api_rate_limiting: settings.api_rate_limiting ?? true,
      });
    }
  }, [settings]);

  const mutation = useMutation({
    mutationFn: updateSettingsBulk,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setSaveStatus('saved');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
    onError: () => setSaveStatus('error'),
  });

  const handleSave = () => {
    setSaveStatus('saving');
    mutation.mutate(formData);
  };

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="text-lg font-semibold text-primary">Security Configuration</h3>
      </div>
      <div className="card-body space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">Two-Factor Authentication</p>
            <p className="text-sm text-secondary">Require 2FA for all users</p>
          </div>
          <Toggle
            checked={formData.two_factor_required}
            onChange={() => setFormData({ ...formData, two_factor_required: !formData.two_factor_required })}
          />
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Session Timeout (minutes)</label>
          <input
            type="number"
            value={formData.session_timeout}
            onChange={(e) => setFormData({ ...formData, session_timeout: parseInt(e.target.value) || 30 })}
            className="input-field w-full"
          />
        </div>
        <div>
          <label className="block text-sm text-secondary mb-2">Password Policy</label>
          <select
            value={formData.password_policy}
            onChange={(e) => setFormData({ ...formData, password_policy: e.target.value })}
            className="input-field w-full"
          >
            <option value="strong">Strong (12+ chars, mixed case, numbers, symbols)</option>
            <option value="medium">Medium (8+ chars, mixed case, numbers)</option>
            <option value="basic">Basic (8+ chars)</option>
          </select>
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">Auto-block Malicious IPs</p>
            <p className="text-sm text-secondary">Automatically block detected threats</p>
          </div>
          <Toggle
            checked={formData.auto_block_malicious_ips}
            onChange={() => setFormData({ ...formData, auto_block_malicious_ips: !formData.auto_block_malicious_ips })}
          />
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-primary">API Rate Limiting</p>
            <p className="text-sm text-secondary">Limit API requests per minute</p>
          </div>
          <Toggle
            checked={formData.api_rate_limiting}
            onChange={() => setFormData({ ...formData, api_rate_limiting: !formData.api_rate_limiting })}
          />
        </div>
        <div className="pt-4">
          <button onClick={handleSave} className="btn btn-primary flex items-center gap-2">
            {saveStatus === 'saving' ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'Saved!' : 'Save Changes'}
          </button>
        </div>
      </div>
    </div>
  );
}

function IntegrationSettings() {
  const queryClient = useQueryClient();
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');
  const [testStatus, setTestStatus] = useState<{ email: 'idle' | 'testing' | 'success' | 'error'; slack: 'idle' | 'testing' | 'success' | 'error' }>({ email: 'idle', slack: 'idle' });

  const { data: settings } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  });

  const [formData, setFormData] = useState({
    email_notifications_enabled: false,
    smtp_server: '',
    smtp_port: 587,
    smtp_username: '',
    smtp_password: '',
    smtp_from_email: '',
    smtp_use_tls: true,
    alert_recipients: '',
    min_notification_severity: 'high',
    slack_notifications_enabled: false,
    slack_webhook_url: '',
    siem_enabled: false,
    siem_endpoint: '',
  });

  useEffect(() => {
    if (settings) {
      setFormData({
        email_notifications_enabled: settings.email_notifications_enabled ?? false,
        smtp_server: settings.smtp_server || '',
        smtp_port: settings.smtp_port || 587,
        smtp_username: settings.smtp_username || '',
        smtp_password: settings.smtp_password || '',
        smtp_from_email: settings.smtp_from_email || '',
        smtp_use_tls: settings.smtp_use_tls ?? true,
        alert_recipients: settings.alert_recipients || '',
        min_notification_severity: settings.min_notification_severity || 'high',
        slack_notifications_enabled: settings.slack_notifications_enabled ?? false,
        slack_webhook_url: settings.slack_webhook_url || '',
        siem_enabled: settings.siem_enabled ?? false,
        siem_endpoint: settings.siem_endpoint || '',
      });
    }
  }, [settings]);

  const mutation = useMutation({
    mutationFn: updateSettingsBulk,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setSaveStatus('saved');
      setTimeout(() => setSaveStatus('idle'), 2000);
    },
    onError: () => setSaveStatus('error'),
  });

  const handleSave = () => {
    setSaveStatus('saving');
    mutation.mutate(formData);
  };

  const handleTestNotification = async (channel: 'email' | 'slack') => {
    setTestStatus({ ...testStatus, [channel]: 'testing' });
    try {
      const result = await testNotifications(channel);
      if (result.results[channel]?.sent) {
        setTestStatus({ ...testStatus, [channel]: 'success' });
      } else {
        setTestStatus({ ...testStatus, [channel]: 'error' });
      }
    } catch {
      setTestStatus({ ...testStatus, [channel]: 'error' });
    }
    setTimeout(() => setTestStatus({ ...testStatus, [channel]: 'idle' }), 3000);
  };

  return (
    <div className="space-y-6">
      {/* Email Notifications */}
      <div className="card">
        <div className="card-header flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Mail className="w-5 h-5 text-green-400" />
            <h3 className="text-lg font-semibold text-primary">Email Notifications (SMTP)</h3>
          </div>
          <Toggle
            checked={formData.email_notifications_enabled}
            onChange={() => setFormData({ ...formData, email_notifications_enabled: !formData.email_notifications_enabled })}
          />
        </div>
        <div className="card-body space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-secondary mb-2">SMTP Server</label>
              <input
                type="text"
                value={formData.smtp_server}
                onChange={(e) => setFormData({ ...formData, smtp_server: e.target.value })}
                placeholder="smtp.gmail.com"
                className="input-field w-full"
              />
            </div>
            <div>
              <label className="block text-sm text-secondary mb-2">SMTP Port</label>
              <input
                type="number"
                value={formData.smtp_port}
                onChange={(e) => setFormData({ ...formData, smtp_port: parseInt(e.target.value) || 587 })}
                className="input-field w-full"
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-secondary mb-2">Username</label>
              <input
                type="text"
                value={formData.smtp_username}
                onChange={(e) => setFormData({ ...formData, smtp_username: e.target.value })}
                placeholder="your-email@gmail.com"
                className="input-field w-full"
              />
            </div>
            <div>
              <label className="block text-sm text-secondary mb-2">Password / App Password</label>
              <input
                type="password"
                value={formData.smtp_password}
                onChange={(e) => setFormData({ ...formData, smtp_password: e.target.value })}
                placeholder="••••••••••••"
                className="input-field w-full"
              />
            </div>
          </div>
          <div>
            <label className="block text-sm text-secondary mb-2">From Email Address</label>
            <input
              type="email"
              value={formData.smtp_from_email}
              onChange={(e) => setFormData({ ...formData, smtp_from_email: e.target.value })}
              placeholder="alerts@cyberdefender.gov.np"
              className="input-field w-full"
            />
          </div>
          <div>
            <label className="block text-sm text-secondary mb-2">Alert Recipients (comma-separated)</label>
            <input
              type="text"
              value={formData.alert_recipients}
              onChange={(e) => setFormData({ ...formData, alert_recipients: e.target.value })}
              placeholder="admin@gov.np, security@gov.np"
              className="input-field w-full"
            />
          </div>
          <div className="flex items-center justify-between">
            <div>
              <p className="text-primary">Use TLS</p>
              <p className="text-sm text-secondary">Enable TLS encryption for SMTP</p>
            </div>
            <Toggle
              checked={formData.smtp_use_tls}
              onChange={() => setFormData({ ...formData, smtp_use_tls: !formData.smtp_use_tls })}
            />
          </div>
          <div className="pt-2">
            <button
              onClick={() => handleTestNotification('email')}
              disabled={!formData.email_notifications_enabled || testStatus.email === 'testing'}
              className="btn btn-secondary flex items-center gap-2"
            >
              {testStatus.email === 'testing' ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : testStatus.email === 'success' ? (
                <CheckCircle className="w-4 h-4 text-green-400" />
              ) : testStatus.email === 'error' ? (
                <AlertCircle className="w-4 h-4 text-red-400" />
              ) : (
                <Send className="w-4 h-4" />
              )}
              {testStatus.email === 'testing' ? 'Sending...' : testStatus.email === 'success' ? 'Sent!' : testStatus.email === 'error' ? 'Failed' : 'Send Test Email'}
            </button>
          </div>
        </div>
      </div>

      {/* Slack Notifications */}
      <div className="card">
        <div className="card-header flex items-center justify-between">
          <div className="flex items-center gap-3">
            <MessageSquare className="w-5 h-5 text-purple-400" />
            <h3 className="text-lg font-semibold text-primary">Slack Notifications</h3>
          </div>
          <Toggle
            checked={formData.slack_notifications_enabled}
            onChange={() => setFormData({ ...formData, slack_notifications_enabled: !formData.slack_notifications_enabled })}
          />
        </div>
        <div className="card-body space-y-4">
          <div>
            <label className="block text-sm text-secondary mb-2">Webhook URL</label>
            <input
              type="text"
              value={formData.slack_webhook_url}
              onChange={(e) => setFormData({ ...formData, slack_webhook_url: e.target.value })}
              placeholder="Enter your Slack webhook URL"
              className="input-field w-full"
            />
            <p className="text-xs text-secondary mt-1">Create a webhook at: Slack App → Incoming Webhooks → Add New Webhook</p>
          </div>
          <div className="pt-2">
            <button
              onClick={() => handleTestNotification('slack')}
              disabled={!formData.slack_notifications_enabled || testStatus.slack === 'testing'}
              className="btn btn-secondary flex items-center gap-2"
            >
              {testStatus.slack === 'testing' ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : testStatus.slack === 'success' ? (
                <CheckCircle className="w-4 h-4 text-green-400" />
              ) : testStatus.slack === 'error' ? (
                <AlertCircle className="w-4 h-4 text-red-400" />
              ) : (
                <Send className="w-4 h-4" />
              )}
              {testStatus.slack === 'testing' ? 'Sending...' : testStatus.slack === 'success' ? 'Sent!' : testStatus.slack === 'error' ? 'Failed' : 'Send Test Message'}
            </button>
          </div>
        </div>
      </div>

      {/* Notification Settings */}
      <div className="card">
        <div className="card-header">
          <h3 className="text-lg font-semibold text-primary">Notification Settings</h3>
        </div>
        <div className="card-body space-y-4">
          <div>
            <label className="block text-sm text-secondary mb-2">Minimum Severity for Notifications</label>
            <select
              value={formData.min_notification_severity}
              onChange={(e) => setFormData({ ...formData, min_notification_severity: e.target.value })}
              className="input-field w-full"
            >
              <option value="low">Low and above (All alerts)</option>
              <option value="medium">Medium and above</option>
              <option value="high">High and above</option>
              <option value="critical">Critical only</option>
            </select>
            <p className="text-xs text-secondary mt-1">Only alerts at or above this severity will trigger notifications</p>
          </div>
        </div>
      </div>

      {/* SIEM Integration */}
      <div className="card">
        <div className="card-header flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Database className="w-5 h-5 text-blue-400" />
            <h3 className="text-lg font-semibold text-primary">SIEM Integration</h3>
          </div>
          <Toggle
            checked={formData.siem_enabled}
            onChange={() => setFormData({ ...formData, siem_enabled: !formData.siem_enabled })}
          />
        </div>
        <div className="card-body">
          <div>
            <label className="block text-sm text-secondary mb-2">SIEM Endpoint URL</label>
            <input
              type="text"
              value={formData.siem_endpoint}
              onChange={(e) => setFormData({ ...formData, siem_endpoint: e.target.value })}
              placeholder="https://siem.example.com/api/logs"
              className="input-field w-full"
            />
          </div>
        </div>
      </div>

      {/* API Keys */}
      <div className="card">
        <div className="card-header">
          <div className="flex items-center gap-3">
            <Key className="w-5 h-5 text-orange-400" />
            <h3 className="text-lg font-semibold text-primary">API Keys</h3>
          </div>
        </div>
        <div className="card-body">
          <div className="flex items-center justify-between">
            <p className="text-secondary">Manage API access tokens for external integrations</p>
            <button className="btn btn-secondary text-sm">Generate Key</button>
          </div>
        </div>
      </div>

      {/* Save Button */}
      <div className="flex justify-end">
        <button onClick={handleSave} className="btn btn-primary flex items-center gap-2">
          {saveStatus === 'saving' ? <Loader2 className="w-4 h-4 animate-spin" /> : saveStatus === 'saved' ? <CheckCircle className="w-4 h-4" /> : <Save className="w-4 h-4" />}
          {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'All Changes Saved!' : 'Save All Settings'}
        </button>
      </div>
    </div>
  );
}

function UserSettings() {
  const { user: currentUser } = useAuth();
  const queryClient = useQueryClient();

  const { data: usersData, isLoading } = useQuery({
    queryKey: ['adminUsers'],
    queryFn: () => getUsers({ page: 1, per_page: 50 }),
    enabled: currentUser?.role === 'admin' || currentUser?.role === 'super_admin',
  });

  const roleMutation = useMutation({
    mutationFn: ({ userId, role }: { userId: number; role: string }) => updateUserRole(userId, role),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['adminUsers'] }),
  });

  const statusMutation = useMutation({
    mutationFn: ({ userId, isActive }: { userId: number; isActive: boolean }) => updateUserStatus(userId, isActive),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['adminUsers'] }),
  });

  const isAdmin = currentUser?.role === 'admin' || currentUser?.role === 'super_admin';

  if (!isAdmin) {
    return (
      <div className="card">
        <div className="card-body text-center py-12">
          <Shield className="w-12 h-12 text-secondary mx-auto mb-4" />
          <p className="text-primary text-lg">Admin Access Required</p>
          <p className="text-secondary mt-2">You need administrator privileges to manage users.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="card">
      <div className="card-header flex items-center justify-between">
        <h3 className="text-lg font-semibold text-primary">User Management</h3>
        <button className="btn btn-primary text-sm flex items-center gap-2">
          <UserPlus className="w-4 h-4" />
          Add User
        </button>
      </div>
      <div className="overflow-x-auto">
        {isLoading ? (
          <div className="p-8 text-center">
            <Loader2 className="w-8 h-8 animate-spin mx-auto text-blue-400" />
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Department</th>
                <th>Role</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {usersData?.data?.map((user: any) => (
                <tr key={user.id}>
                  <td className="text-primary">{user.full_name || user.username}</td>
                  <td className="text-secondary">{user.email}</td>
                  <td className="text-secondary">{user.department || '-'}</td>
                  <td>
                    <select
                      value={user.role}
                      onChange={(e) => roleMutation.mutate({ userId: user.id, role: e.target.value })}
                      className="input-field text-sm py-1"
                      disabled={user.id === currentUser?.id}
                    >
                      <option value="viewer">Viewer</option>
                      <option value="analyst">Analyst</option>
                      <option value="admin">Admin</option>
                      <option value="super_admin">Super Admin</option>
                    </select>
                  </td>
                  <td>
                    <span className={`badge ${user.is_active ? 'badge-low' : 'badge-critical'}`}>
                      {user.is_active ? 'Active' : 'Disabled'}
                    </span>
                  </td>
                  <td>
                    <button
                      onClick={() => statusMutation.mutate({ userId: user.id, isActive: !user.is_active })}
                      className={`text-sm ${user.is_active ? 'text-red-400 hover:text-red-300' : 'text-green-400 hover:text-green-300'}`}
                      disabled={user.id === currentUser?.id}
                    >
                      {user.is_active ? 'Disable' : 'Enable'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function Toggle({ checked, onChange }: { checked: boolean; onChange: () => void }) {
  return (
    <button
      onClick={onChange}
      className={`w-12 h-6 rounded-full transition-colors ${
        checked ? 'bg-blue-600' : 'bg-slate-600'
      }`}
    >
      <div
        className={`w-5 h-5 rounded-full bg-white transition-transform ${
          checked ? 'translate-x-6' : 'translate-x-0.5'
        }`}
      />
    </button>
  );
}

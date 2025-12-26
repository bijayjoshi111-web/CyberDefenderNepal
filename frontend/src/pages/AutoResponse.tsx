import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Zap,
  Shield,
  Play,
  Pause,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Loader2,
  Plus,
  Settings,
  RotateCcw,
  Eye,
  ChevronDown,
  ChevronUp,
  Ban,
  UserX,
  FileX,
  Server,
  Activity,
  History,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';

interface ResponseRule {
  rule_id: string;
  name: string;
  description: string;
  actions: string[];
  enabled: boolean;
  requires_approval: boolean;
  last_triggered: string | null;
  priority: number;
}

interface PendingApproval {
  request_id: string;
  execution_id: string;
  rule_name: string;
  requested_at: string;
  expires_at: string | null;
  approvers: string[];
  escalation_level: number;
}

interface Execution {
  execution_id: string;
  rule_id: string;
  status: string;
  executed_at: string;
  actions_taken: string[];
}

interface RollbackAction {
  rollback_id: string;
  execution_id: string;
  action: string;
  target: string;
  applied_at: string;
  rolled_back: boolean;
}

interface Statistics {
  total_executions: number;
  blocked_ips: number;
  quarantined_files: number;
  disabled_users: number;
  isolated_endpoints: number;
  rules_count: number;
  enabled_rules: number;
  pending_approvals: number;
  rollback_available: number;
}

// Mock API functions - replace with actual API calls
const fetchAutoResponseRules = async (): Promise<ResponseRule[]> => {
  const response = await fetch('/api/v1/auto-response/rules');
  if (!response.ok) throw new Error('Failed to fetch rules');
  return response.json();
};

const fetchPendingApprovals = async (): Promise<PendingApproval[]> => {
  const response = await fetch('/api/v1/auto-response/approvals/pending');
  if (!response.ok) throw new Error('Failed to fetch approvals');
  return response.json();
};

const fetchStatistics = async (): Promise<Statistics> => {
  const response = await fetch('/api/v1/auto-response/statistics');
  if (!response.ok) throw new Error('Failed to fetch statistics');
  return response.json();
};

const fetchExecutions = async (): Promise<Execution[]> => {
  const response = await fetch('/api/v1/auto-response/executions?limit=50');
  if (!response.ok) throw new Error('Failed to fetch executions');
  return response.json();
};

const fetchRollbackHistory = async (): Promise<RollbackAction[]> => {
  const response = await fetch('/api/v1/auto-response/rollbacks');
  if (!response.ok) throw new Error('Failed to fetch rollbacks');
  return response.json();
};

const approveRequest = async (requestId: string): Promise<void> => {
  const response = await fetch(`/api/v1/auto-response/approvals/${requestId}/approve`, {
    method: 'POST',
  });
  if (!response.ok) throw new Error('Failed to approve');
};

const rejectRequest = async (requestId: string, reason: string): Promise<void> => {
  const response = await fetch(`/api/v1/auto-response/approvals/${requestId}/reject`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason }),
  });
  if (!response.ok) throw new Error('Failed to reject');
};

const toggleRule = async (ruleId: string, enabled: boolean): Promise<void> => {
  const response = await fetch(`/api/v1/auto-response/rules/${ruleId}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  });
  if (!response.ok) throw new Error('Failed to update rule');
};

const rollbackAction = async (rollbackId: string): Promise<void> => {
  const response = await fetch(`/api/v1/auto-response/rollbacks/${rollbackId}`, {
    method: 'POST',
  });
  if (!response.ok) throw new Error('Failed to rollback');
};

export default function AutoResponse() {
  const { user } = useAuth();
  const [activeTab, setActiveTab] = useState('overview');

  const isAdmin = user?.role === 'admin' || user?.role === 'super_admin';

  const tabs = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'rules', label: 'Rules', icon: Shield },
    { id: 'approvals', label: 'Pending Approvals', icon: Clock },
    { id: 'history', label: 'History', icon: History },
    { id: 'rollback', label: 'Rollback', icon: RotateCcw },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-primary flex items-center gap-3">
            <Zap className="w-7 h-7 text-yellow-400" />
            Auto-Response Engine
          </h1>
          <p className="text-secondary mt-1">
            Automated incident response and threat mitigation
          </p>
        </div>
        {isAdmin && (
          <button className="btn btn-primary flex items-center gap-2">
            <Plus className="w-4 h-4" />
            Create Rule
          </button>
        )}
      </div>

      {/* Tabs */}
      <div className="border-b border-slate-700">
        <nav className="flex gap-4">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-4 py-3 border-b-2 transition-colors ${
                activeTab === tab.id
                  ? 'border-blue-500 text-blue-400'
                  : 'border-transparent text-secondary hover:text-primary'
              }`}
            >
              <tab.icon className="w-4 h-4" />
              {tab.label}
              {tab.id === 'approvals' && <PendingBadge />}
            </button>
          ))}
        </nav>
      </div>

      {/* Content */}
      {activeTab === 'overview' && <OverviewTab />}
      {activeTab === 'rules' && <RulesTab isAdmin={isAdmin} />}
      {activeTab === 'approvals' && <ApprovalsTab isAdmin={isAdmin} />}
      {activeTab === 'history' && <HistoryTab />}
      {activeTab === 'rollback' && <RollbackTab isAdmin={isAdmin} />}
    </div>
  );
}

function PendingBadge() {
  const { data: approvals } = useQuery({
    queryKey: ['pendingApprovals'],
    queryFn: fetchPendingApprovals,
    refetchInterval: 30000,
  });

  const count = approvals?.length || 0;
  if (count === 0) return null;

  return (
    <span className="bg-red-500 text-white text-xs px-2 py-0.5 rounded-full">
      {count}
    </span>
  );
}

function OverviewTab() {
  const { data: stats, isLoading } = useQuery({
    queryKey: ['autoResponseStats'],
    queryFn: fetchStatistics,
    refetchInterval: 30000,
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
      </div>
    );
  }

  const statCards = [
    { label: 'Total Executions', value: stats?.total_executions || 0, icon: Zap, color: 'blue' },
    { label: 'Blocked IPs', value: stats?.blocked_ips || 0, icon: Ban, color: 'red' },
    { label: 'Quarantined Files', value: stats?.quarantined_files || 0, icon: FileX, color: 'orange' },
    { label: 'Disabled Users', value: stats?.disabled_users || 0, icon: UserX, color: 'purple' },
    { label: 'Isolated Endpoints', value: stats?.isolated_endpoints || 0, icon: Server, color: 'yellow' },
    { label: 'Active Rules', value: `${stats?.enabled_rules || 0}/${stats?.rules_count || 0}`, icon: Shield, color: 'green' },
    { label: 'Pending Approvals', value: stats?.pending_approvals || 0, icon: Clock, color: 'cyan' },
    { label: 'Rollback Available', value: stats?.rollback_available || 0, icon: RotateCcw, color: 'pink' },
  ];

  const colorClasses: Record<string, string> = {
    blue: 'text-blue-400 bg-blue-500/20',
    red: 'text-red-400 bg-red-500/20',
    orange: 'text-orange-400 bg-orange-500/20',
    purple: 'text-purple-400 bg-purple-500/20',
    yellow: 'text-yellow-400 bg-yellow-500/20',
    green: 'text-green-400 bg-green-500/20',
    cyan: 'text-cyan-400 bg-cyan-500/20',
    pink: 'text-pink-400 bg-pink-500/20',
  };

  return (
    <div className="grid grid-cols-4 gap-4">
      {statCards.map((stat) => (
        <div key={stat.label} className="card">
          <div className="card-body">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-secondary text-sm">{stat.label}</p>
                <p className="text-2xl font-bold text-primary mt-1">{stat.value}</p>
              </div>
              <div className={`p-3 rounded-lg ${colorClasses[stat.color]}`}>
                <stat.icon className="w-6 h-6" />
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function RulesTab({ isAdmin }: { isAdmin: boolean }) {
  const queryClient = useQueryClient();
  const [expandedRule, setExpandedRule] = useState<string | null>(null);

  const { data: rules, isLoading } = useQuery({
    queryKey: ['autoResponseRules'],
    queryFn: fetchAutoResponseRules,
  });

  const toggleMutation = useMutation({
    mutationFn: ({ ruleId, enabled }: { ruleId: string; enabled: boolean }) =>
      toggleRule(ruleId, enabled),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['autoResponseRules'] }),
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
      </div>
    );
  }

  const actionIcons: Record<string, React.ReactNode> = {
    block_ip: <Ban className="w-4 h-4 text-red-400" />,
    quarantine_file: <FileX className="w-4 h-4 text-orange-400" />,
    disable_user: <UserX className="w-4 h-4 text-purple-400" />,
    isolate_endpoint: <Server className="w-4 h-4 text-yellow-400" />,
    send_alert: <AlertTriangle className="w-4 h-4 text-blue-400" />,
    rate_limit: <Activity className="w-4 h-4 text-cyan-400" />,
  };

  return (
    <div className="space-y-4">
      {rules?.map((rule) => (
        <div key={rule.rule_id} className="card">
          <div
            className="card-body cursor-pointer"
            onClick={() => setExpandedRule(expandedRule === rule.rule_id ? null : rule.rule_id)}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-4">
                <div className={`p-2 rounded-lg ${rule.enabled ? 'bg-green-500/20' : 'bg-slate-600/50'}`}>
                  {rule.enabled ? (
                    <Play className="w-5 h-5 text-green-400" />
                  ) : (
                    <Pause className="w-5 h-5 text-slate-400" />
                  )}
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-primary font-semibold">{rule.name}</h3>
                    {rule.requires_approval && (
                      <span className="badge badge-medium text-xs">Requires Approval</span>
                    )}
                    <span className="text-xs text-secondary">Priority: {rule.priority}</span>
                  </div>
                  <p className="text-secondary text-sm mt-1">{rule.description}</p>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <div className="flex gap-1">
                  {rule.actions.slice(0, 3).map((action) => (
                    <span key={action} className="p-1 bg-tertiary rounded" title={action}>
                      {actionIcons[action] || <Settings className="w-4 h-4" />}
                    </span>
                  ))}
                  {rule.actions.length > 3 && (
                    <span className="text-xs text-secondary self-center">+{rule.actions.length - 3}</span>
                  )}
                </div>
                {isAdmin && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleMutation.mutate({ ruleId: rule.rule_id, enabled: !rule.enabled });
                    }}
                    className={`px-3 py-1 rounded text-sm ${
                      rule.enabled
                        ? 'bg-red-500/20 text-red-400 hover:bg-red-500/30'
                        : 'bg-green-500/20 text-green-400 hover:bg-green-500/30'
                    }`}
                  >
                    {rule.enabled ? 'Disable' : 'Enable'}
                  </button>
                )}
                {expandedRule === rule.rule_id ? (
                  <ChevronUp className="w-5 h-5 text-secondary" />
                ) : (
                  <ChevronDown className="w-5 h-5 text-secondary" />
                )}
              </div>
            </div>

            {expandedRule === rule.rule_id && (
              <div className="mt-4 pt-4 border-t border-slate-700">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <p className="text-secondary text-sm">Actions</p>
                    <div className="flex flex-wrap gap-2 mt-2">
                      {rule.actions.map((action) => (
                        <span
                          key={action}
                          className="px-2 py-1 bg-tertiary rounded text-sm text-primary flex items-center gap-1"
                        >
                          {actionIcons[action]}
                          {action.replace('_', ' ')}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div>
                    <p className="text-secondary text-sm">Last Triggered</p>
                    <p className="text-primary mt-2">
                      {rule.last_triggered
                        ? new Date(rule.last_triggered).toLocaleString()
                        : 'Never'}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

function ApprovalsTab({ isAdmin }: { isAdmin: boolean }) {
  const queryClient = useQueryClient();
  const [rejectReason, setRejectReason] = useState<string>('');
  const [rejectingId, setRejectingId] = useState<string | null>(null);

  const { data: approvals, isLoading } = useQuery({
    queryKey: ['pendingApprovals'],
    queryFn: fetchPendingApprovals,
    refetchInterval: 10000,
  });

  const approveMutation = useMutation({
    mutationFn: approveRequest,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pendingApprovals'] });
      queryClient.invalidateQueries({ queryKey: ['autoResponseStats'] });
    },
  });

  const rejectMutation = useMutation({
    mutationFn: ({ requestId, reason }: { requestId: string; reason: string }) =>
      rejectRequest(requestId, reason),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pendingApprovals'] });
      setRejectingId(null);
      setRejectReason('');
    },
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
      </div>
    );
  }

  if (!approvals?.length) {
    return (
      <div className="card">
        <div className="card-body text-center py-12">
          <CheckCircle className="w-12 h-12 text-green-400 mx-auto mb-4" />
          <p className="text-primary text-lg">No Pending Approvals</p>
          <p className="text-secondary mt-2">All auto-response actions are up to date.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {approvals.map((approval) => {
        const expiresAt = approval.expires_at ? new Date(approval.expires_at) : null;
        const isExpiringSoon = expiresAt && expiresAt.getTime() - Date.now() < 300000; // 5 minutes

        return (
          <div key={approval.request_id} className="card">
            <div className="card-body">
              <div className="flex items-start justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-5 h-5 text-yellow-400" />
                    <h3 className="text-primary font-semibold">{approval.rule_name}</h3>
                    {approval.escalation_level > 0 && (
                      <span className="badge badge-high text-xs">
                        Escalation Level {approval.escalation_level}
                      </span>
                    )}
                  </div>
                  <div className="mt-2 space-y-1 text-sm">
                    <p className="text-secondary">
                      Request ID: <span className="text-primary font-mono">{approval.request_id}</span>
                    </p>
                    <p className="text-secondary">
                      Requested: {new Date(approval.requested_at).toLocaleString()}
                    </p>
                    {expiresAt && (
                      <p className={isExpiringSoon ? 'text-red-400' : 'text-secondary'}>
                        Expires: {expiresAt.toLocaleString()}
                        {isExpiringSoon && ' (Expiring soon!)'}
                      </p>
                    )}
                    <p className="text-secondary">
                      Approvers: {approval.approvers.join(', ')}
                    </p>
                  </div>
                </div>

                {isAdmin && (
                  <div className="flex flex-col gap-2">
                    {rejectingId === approval.request_id ? (
                      <div className="space-y-2">
                        <input
                          type="text"
                          value={rejectReason}
                          onChange={(e) => setRejectReason(e.target.value)}
                          placeholder="Rejection reason"
                          className="input-field text-sm"
                        />
                        <div className="flex gap-2">
                          <button
                            onClick={() => rejectMutation.mutate({
                              requestId: approval.request_id,
                              reason: rejectReason,
                            })}
                            className="btn btn-secondary text-sm flex items-center gap-1"
                            disabled={rejectMutation.isPending}
                          >
                            Confirm
                          </button>
                          <button
                            onClick={() => setRejectingId(null)}
                            className="btn text-sm"
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <>
                        <button
                          onClick={() => approveMutation.mutate(approval.request_id)}
                          disabled={approveMutation.isPending}
                          className="btn btn-primary text-sm flex items-center gap-1"
                        >
                          {approveMutation.isPending ? (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          ) : (
                            <CheckCircle className="w-4 h-4" />
                          )}
                          Approve
                        </button>
                        <button
                          onClick={() => setRejectingId(approval.request_id)}
                          className="btn btn-secondary text-sm flex items-center gap-1 text-red-400"
                        >
                          <XCircle className="w-4 h-4" />
                          Reject
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

function HistoryTab() {
  const { data: executions, isLoading } = useQuery({
    queryKey: ['autoResponseExecutions'],
    queryFn: fetchExecutions,
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
      </div>
    );
  }

  const statusColors: Record<string, string> = {
    executed: 'badge-low',
    pending: 'badge-medium',
    pending_approval: 'badge-high',
    failed: 'badge-critical',
    cancelled: 'badge-medium',
    rejected: 'badge-critical',
  };

  return (
    <div className="card">
      <div className="overflow-x-auto">
        <table className="data-table">
          <thead>
            <tr>
              <th>Execution ID</th>
              <th>Rule</th>
              <th>Status</th>
              <th>Actions Taken</th>
              <th>Executed At</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {executions?.map((execution) => (
              <tr key={execution.execution_id}>
                <td className="font-mono text-sm text-primary">{execution.execution_id}</td>
                <td className="text-secondary">{execution.rule_id}</td>
                <td>
                  <span className={`badge ${statusColors[execution.status] || 'badge-medium'}`}>
                    {execution.status.replace('_', ' ')}
                  </span>
                </td>
                <td>
                  <div className="flex flex-wrap gap-1">
                    {execution.actions_taken.slice(0, 2).map((action, i) => (
                      <span key={i} className="text-xs bg-tertiary px-2 py-0.5 rounded text-secondary">
                        {action.split(':')[0]}
                      </span>
                    ))}
                    {execution.actions_taken.length > 2 && (
                      <span className="text-xs text-secondary">+{execution.actions_taken.length - 2}</span>
                    )}
                  </div>
                </td>
                <td className="text-secondary text-sm">
                  {new Date(execution.executed_at).toLocaleString()}
                </td>
                <td>
                  <button className="text-blue-400 hover:text-blue-300 text-sm flex items-center gap-1">
                    <Eye className="w-4 h-4" />
                    View
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RollbackTab({ isAdmin }: { isAdmin: boolean }) {
  const queryClient = useQueryClient();

  const { data: rollbacks, isLoading } = useQuery({
    queryKey: ['rollbackHistory'],
    queryFn: fetchRollbackHistory,
  });

  const rollbackMutation = useMutation({
    mutationFn: rollbackAction,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rollbackHistory'] });
      queryClient.invalidateQueries({ queryKey: ['autoResponseStats'] });
    },
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
      </div>
    );
  }

  const availableRollbacks = rollbacks?.filter((r) => !r.rolled_back) || [];
  const completedRollbacks = rollbacks?.filter((r) => r.rolled_back) || [];

  return (
    <div className="space-y-6">
      {/* Available Rollbacks */}
      <div>
        <h3 className="text-lg font-semibold text-primary mb-4">Available Rollbacks</h3>
        {availableRollbacks.length === 0 ? (
          <div className="card">
            <div className="card-body text-center py-8">
              <RotateCcw className="w-8 h-8 text-secondary mx-auto mb-2" />
              <p className="text-secondary">No rollback actions available</p>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            {availableRollbacks.map((rollback) => (
              <div key={rollback.rollback_id} className="card">
                <div className="card-body flex items-center justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-primary font-medium">{rollback.action.replace('_', ' ')}</span>
                      <span className="text-secondary">on</span>
                      <span className="text-primary font-mono">{rollback.target}</span>
                    </div>
                    <p className="text-secondary text-sm mt-1">
                      Applied: {new Date(rollback.applied_at).toLocaleString()}
                    </p>
                  </div>
                  {isAdmin && (
                    <button
                      onClick={() => rollbackMutation.mutate(rollback.rollback_id)}
                      disabled={rollbackMutation.isPending}
                      className="btn btn-secondary flex items-center gap-2"
                    >
                      {rollbackMutation.isPending ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <RotateCcw className="w-4 h-4" />
                      )}
                      Rollback
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Completed Rollbacks */}
      {completedRollbacks.length > 0 && (
        <div>
          <h3 className="text-lg font-semibold text-primary mb-4">Completed Rollbacks</h3>
          <div className="card">
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Applied At</th>
                    <th>Rolled Back At</th>
                  </tr>
                </thead>
                <tbody>
                  {completedRollbacks.map((rollback) => (
                    <tr key={rollback.rollback_id}>
                      <td className="text-primary">{rollback.action.replace('_', ' ')}</td>
                      <td className="text-secondary font-mono">{rollback.target}</td>
                      <td className="text-secondary text-sm">
                        {new Date(rollback.applied_at).toLocaleString()}
                      </td>
                      <td className="text-secondary text-sm">
                        {rollback.rolled_back ? 'Yes' : 'No'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

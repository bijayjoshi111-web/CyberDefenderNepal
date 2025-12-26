import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  FileText,
  Download,
  Calendar,
  TrendingUp,
  Shield,
  AlertTriangle,
  ChevronDown,
  FileSpreadsheet,
  FileJson,
  Loader2,
  Clock,
  Plus,
  Trash2,
  Mail,
  Play,
  Edit,
  CheckCircle,
  XCircle,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import {
  getExecutiveReport,
  getLogStatistics,
  exportAlerts,
  exportVulnerabilities,
  exportNetworkDevices,
  exportFullReport,
  downloadBlob,
} from '../services/api';

const COLORS = ['#ef4444', '#f97316', '#eab308', '#22c55e'];

export default function Reports() {
  const [showExportMenu, setShowExportMenu] = useState(false);
  const [exporting, setExporting] = useState<string | null>(null);

  const { data: executiveReport } = useQuery({
    queryKey: ['executiveReport'],
    queryFn: getExecutiveReport,
  });

  useQuery({
    queryKey: ['logStats'],
    queryFn: () => getLogStatistics(168),
  });

  const handleExport = async (type: string) => {
    setExporting(type);
    try {
      let blob: Blob;
      let filename: string;

      switch (type) {
        case 'alerts':
          blob = await exportAlerts();
          filename = 'alerts_export.csv';
          break;
        case 'vulnerabilities':
          blob = await exportVulnerabilities();
          filename = 'vulnerabilities_export.csv';
          break;
        case 'devices':
          blob = await exportNetworkDevices();
          filename = 'network_devices_export.csv';
          break;
        case 'full':
          blob = await exportFullReport();
          filename = 'security_report.json';
          break;
        default:
          return;
      }

      downloadBlob(blob, filename);
    } catch (error) {
      console.error('Export failed:', error);
    } finally {
      setExporting(null);
      setShowExportMenu(false);
    }
  };

  const categoryData = executiveReport?.events_by_category
    ? Object.entries(executiveReport.events_by_category).map(([name, value]) => ({
        name,
        value: value as number,
      }))
    : [];

  const severityData = executiveReport?.events_by_severity
    ? Object.entries(executiveReport.events_by_severity).map(([name, value], i) => ({
        name,
        value: value as number,
        color: COLORS[i % COLORS.length],
      }))
    : [];

  const topSourcesData = executiveReport?.top_threat_sources
    ? Object.entries(executiveReport.top_threat_sources)
        .slice(0, 10)
        .map(([ip, count]) => ({
          ip,
          count: count as number,
        }))
    : [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Reports & Analytics</h1>
          <p className="text-slate-400 mt-1">
            Executive summaries and detailed security reports
          </p>
        </div>
        <div className="export-dropdown">
          <button
            onClick={() => setShowExportMenu(!showExportMenu)}
            className="btn btn-primary flex items-center gap-2"
          >
            {exporting ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Download className="w-4 h-4" />
            )}
            Export Report
            <ChevronDown className="w-4 h-4" />
          </button>

          {showExportMenu && (
            <div className="export-dropdown-content">
              <button
                onClick={() => handleExport('alerts')}
                className="export-dropdown-item"
                disabled={!!exporting}
              >
                <FileSpreadsheet className="w-4 h-4" />
                Alerts (CSV)
              </button>
              <button
                onClick={() => handleExport('vulnerabilities')}
                className="export-dropdown-item"
                disabled={!!exporting}
              >
                <FileSpreadsheet className="w-4 h-4" />
                Vulnerabilities (CSV)
              </button>
              <button
                onClick={() => handleExport('devices')}
                className="export-dropdown-item"
                disabled={!!exporting}
              >
                <FileSpreadsheet className="w-4 h-4" />
                Network Devices (CSV)
              </button>
              <button
                onClick={() => handleExport('full')}
                className="export-dropdown-item"
                disabled={!!exporting}
              >
                <FileJson className="w-4 h-4" />
                Full Report (JSON)
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Executive Summary */}
      <div className="card">
        <div className="card-header flex items-center justify-between">
          <h3 className="text-lg font-semibold text-white">Executive Summary</h3>
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <Calendar className="w-4 h-4" />
            {executiveReport?.period || 'Last 7 days'}
          </div>
        </div>
        <div className="card-body">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
            <div className="text-center p-4 bg-slate-900 rounded-lg">
              <FileText className="w-8 h-8 text-blue-400 mx-auto mb-2" />
              <div className="text-3xl font-bold text-white">
                {executiveReport?.highlights?.total_security_events?.toLocaleString() || 0}
              </div>
              <div className="text-sm text-slate-400">Total Events</div>
            </div>
            <div className="text-center p-4 bg-slate-900 rounded-lg">
              <AlertTriangle className="w-8 h-8 text-red-400 mx-auto mb-2" />
              <div className="text-3xl font-bold text-red-400">
                {executiveReport?.highlights?.critical_incidents || 0}
              </div>
              <div className="text-sm text-slate-400">Critical Incidents</div>
            </div>
            <div className="text-center p-4 bg-slate-900 rounded-lg">
              <Shield className="w-8 h-8 text-orange-400 mx-auto mb-2" />
              <div className="text-3xl font-bold text-orange-400 capitalize">
                {executiveReport?.highlights?.risk_level || 'Unknown'}
              </div>
              <div className="text-sm text-slate-400">Risk Level</div>
            </div>
            <div className="text-center p-4 bg-slate-900 rounded-lg">
              <TrendingUp className="w-8 h-8 text-green-400 mx-auto mb-2" />
              <div className="text-3xl font-bold text-white">
                {((executiveReport?.highlights?.risk_score || 0) * 100).toFixed(0)}%
              </div>
              <div className="text-sm text-slate-400">Risk Score</div>
            </div>
          </div>

          {/* Recommendations */}
          {executiveReport?.recommendations?.length > 0 && (
            <div className="bg-slate-900 rounded-lg p-6">
              <h4 className="text-lg font-semibold text-white mb-4">Key Recommendations</h4>
              <ul className="space-y-3">
                {executiveReport.recommendations.map((rec: string, i: number) => (
                  <li key={i} className="flex items-start gap-3">
                    <span className="w-6 h-6 bg-blue-500/20 rounded-full flex items-center justify-center flex-shrink-0 mt-0.5">
                      <span className="text-blue-400 text-sm font-bold">{i + 1}</span>
                    </span>
                    <span className="text-slate-300">{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Events by Category */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Events by Category</h3>
          </div>
          <div className="card-body">
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={12} />
                  <YAxis
                    dataKey="name"
                    type="category"
                    stroke="#94a3b8"
                    fontSize={12}
                    width={100}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                    }}
                  />
                  <Bar dataKey="value" fill="#3b82f6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Events by Severity */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Events by Severity</h3>
          </div>
          <div className="card-body">
            <div className="h-64 flex items-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={80}
                    paddingAngle={2}
                    dataKey="value"
                    label={({ name, value }) => `${name}: ${value}`}
                    labelLine={false}
                  >
                    {severityData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#1e293b',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="flex justify-center gap-4 mt-4">
              {severityData.map((item) => (
                <div key={item.name} className="flex items-center gap-2">
                  <div
                    className="w-3 h-3 rounded-full"
                    style={{ backgroundColor: item.color }}
                  />
                  <span className="text-sm text-slate-400 capitalize">{item.name}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Top Threat Sources */}
      <div className="card">
        <div className="card-header">
          <h3 className="text-lg font-semibold text-white">Top Threat Sources</h3>
        </div>
        <div className="card-body">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topSourcesData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="ip" stroke="#94a3b8" fontSize={10} angle={-45} textAnchor="end" height={60} />
                <YAxis stroke="#94a3b8" fontSize={12} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#1e293b',
                    border: '1px solid #334155',
                    borderRadius: '8px',
                  }}
                />
                <Bar dataKey="count" fill="#ef4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Report Templates */}
      <div className="card">
        <div className="card-header">
          <h3 className="text-lg font-semibold text-white">Report Templates</h3>
        </div>
        <div className="card-body">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <ReportTemplate
              title="Daily Security Report"
              description="Summary of security events from the past 24 hours"
              icon={FileText}
            />
            <ReportTemplate
              title="Weekly Threat Analysis"
              description="Detailed analysis of threats and vulnerabilities"
              icon={Shield}
            />
            <ReportTemplate
              title="Compliance Report"
              description="Security compliance status against frameworks"
              icon={Calendar}
            />
          </div>
        </div>
      </div>

      {/* Scheduled Reports */}
      <ScheduledReportsSection />
    </div>
  );
}

function ReportTemplate({
  title,
  description,
  icon: Icon,
}: {
  title: string;
  description: string;
  icon: any;
}) {
  return (
    <div className="p-4 bg-slate-900 rounded-lg border border-slate-700 hover:border-blue-500 transition-colors cursor-pointer">
      <div className="flex items-start gap-4">
        <div className="p-3 bg-blue-500/20 rounded-lg">
          <Icon className="w-6 h-6 text-blue-400" />
        </div>
        <div>
          <h4 className="text-white font-medium mb-1">{title}</h4>
          <p className="text-sm text-slate-400">{description}</p>
        </div>
      </div>
    </div>
  );
}

// Scheduled Reports Types
interface ScheduledReport {
  id: string;
  name: string;
  type: string;
  schedule: string;
  recipients: string[];
  enabled: boolean;
  lastRun: string | null;
  nextRun: string | null;
  format: string;
}

// Mock API functions - replace with actual API calls
const fetchScheduledReports = async (): Promise<ScheduledReport[]> => {
  // Mock data for demonstration
  return [
    {
      id: '1',
      name: 'Daily Security Summary',
      type: 'security_summary',
      schedule: '0 8 * * *',
      recipients: ['admin@gov.np', 'security@gov.np'],
      enabled: true,
      lastRun: new Date(Date.now() - 86400000).toISOString(),
      nextRun: new Date(Date.now() + 43200000).toISOString(),
      format: 'pdf',
    },
    {
      id: '2',
      name: 'Weekly Threat Report',
      type: 'threat_analysis',
      schedule: '0 9 * * 1',
      recipients: ['ciso@gov.np'],
      enabled: true,
      lastRun: new Date(Date.now() - 604800000).toISOString(),
      nextRun: new Date(Date.now() + 259200000).toISOString(),
      format: 'pdf',
    },
    {
      id: '3',
      name: 'Monthly Compliance Report',
      type: 'compliance',
      schedule: '0 10 1 * *',
      recipients: ['compliance@gov.np', 'audit@gov.np'],
      enabled: false,
      lastRun: new Date(Date.now() - 2592000000).toISOString(),
      nextRun: null,
      format: 'xlsx',
    },
  ];
};

const createScheduledReport = async (report: Omit<ScheduledReport, 'id' | 'lastRun' | 'nextRun'>): Promise<ScheduledReport> => {
  // API call would go here
  return { ...report, id: Date.now().toString(), lastRun: null, nextRun: new Date(Date.now() + 86400000).toISOString() };
};

const updateScheduledReport = async (_id: string, _updates: Partial<ScheduledReport>): Promise<void> => {
  // API call would go here
};

const deleteScheduledReport = async (_id: string): Promise<void> => {
  // API call would go here
};

const runReportNow = async (_id: string): Promise<void> => {
  // API call would go here
};

function ScheduledReportsSection() {
  const queryClient = useQueryClient();
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingReport, setEditingReport] = useState<ScheduledReport | null>(null);

  const { data: scheduledReports, isLoading } = useQuery({
    queryKey: ['scheduledReports'],
    queryFn: fetchScheduledReports,
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      updateScheduledReport(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scheduledReports'] }),
  });

  const deleteMutation = useMutation({
    mutationFn: deleteScheduledReport,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scheduledReports'] }),
  });

  const runNowMutation = useMutation({
    mutationFn: runReportNow,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scheduledReports'] }),
  });

  const formatSchedule = (cron: string): string => {
    const scheduleMap: Record<string, string> = {
      '0 8 * * *': 'Daily at 8:00 AM',
      '0 9 * * 1': 'Weekly on Monday at 9:00 AM',
      '0 10 1 * *': 'Monthly on 1st at 10:00 AM',
      '0 0 * * *': 'Daily at midnight',
    };
    return scheduleMap[cron] || cron;
  };

  const formatTypeLabel = (type: string): string => {
    const typeMap: Record<string, string> = {
      security_summary: 'Security Summary',
      threat_analysis: 'Threat Analysis',
      compliance: 'Compliance Report',
      vulnerability: 'Vulnerability Report',
      network: 'Network Analysis',
      executive: 'Executive Summary',
    };
    return typeMap[type] || type;
  };

  return (
    <div className="card">
      <div className="card-header flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Clock className="w-5 h-5 text-blue-400" />
          <h3 className="text-lg font-semibold text-white">Scheduled Reports</h3>
        </div>
        <button
          onClick={() => setShowCreateModal(true)}
          className="btn btn-primary text-sm flex items-center gap-2"
        >
          <Plus className="w-4 h-4" />
          Schedule New Report
        </button>
      </div>

      <div className="overflow-x-auto">
        {isLoading ? (
          <div className="p-8 text-center">
            <Loader2 className="w-8 h-8 animate-spin mx-auto text-blue-400" />
          </div>
        ) : !scheduledReports?.length ? (
          <div className="p-8 text-center">
            <Calendar className="w-12 h-12 text-slate-600 mx-auto mb-4" />
            <p className="text-slate-400">No scheduled reports</p>
            <p className="text-sm text-slate-500 mt-1">
              Create your first scheduled report to automate security reporting
            </p>
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Status</th>
                <th>Report Name</th>
                <th>Type</th>
                <th>Schedule</th>
                <th>Recipients</th>
                <th>Last Run</th>
                <th>Next Run</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {scheduledReports.map((report) => (
                <tr key={report.id}>
                  <td>
                    <button
                      onClick={() => toggleMutation.mutate({ id: report.id, enabled: !report.enabled })}
                      className={`p-1 rounded ${report.enabled ? 'text-green-400' : 'text-slate-500'}`}
                      title={report.enabled ? 'Enabled - Click to disable' : 'Disabled - Click to enable'}
                    >
                      {report.enabled ? (
                        <CheckCircle className="w-5 h-5" />
                      ) : (
                        <XCircle className="w-5 h-5" />
                      )}
                    </button>
                  </td>
                  <td className="text-white font-medium">{report.name}</td>
                  <td>
                    <span className="badge badge-medium text-xs">
                      {formatTypeLabel(report.type)}
                    </span>
                  </td>
                  <td className="text-slate-400 text-sm">{formatSchedule(report.schedule)}</td>
                  <td>
                    <div className="flex items-center gap-1">
                      <Mail className="w-4 h-4 text-slate-500" />
                      <span className="text-sm text-slate-400">
                        {report.recipients.length} recipient{report.recipients.length !== 1 ? 's' : ''}
                      </span>
                    </div>
                  </td>
                  <td className="text-sm text-slate-400">
                    {report.lastRun ? new Date(report.lastRun).toLocaleDateString() : 'Never'}
                  </td>
                  <td className="text-sm text-slate-400">
                    {report.nextRun && report.enabled ? new Date(report.nextRun).toLocaleDateString() : '-'}
                  </td>
                  <td>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => runNowMutation.mutate(report.id)}
                        disabled={runNowMutation.isPending}
                        className="p-1 text-blue-400 hover:text-blue-300"
                        title="Run now"
                      >
                        {runNowMutation.isPending ? (
                          <Loader2 className="w-4 h-4 animate-spin" />
                        ) : (
                          <Play className="w-4 h-4" />
                        )}
                      </button>
                      <button
                        onClick={() => setEditingReport(report)}
                        className="p-1 text-slate-400 hover:text-white"
                        title="Edit"
                      >
                        <Edit className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => {
                          if (confirm('Are you sure you want to delete this scheduled report?')) {
                            deleteMutation.mutate(report.id);
                          }
                        }}
                        className="p-1 text-red-400 hover:text-red-300"
                        title="Delete"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Create/Edit Modal */}
      {(showCreateModal || editingReport) && (
        <ScheduledReportModal
          report={editingReport}
          onClose={() => {
            setShowCreateModal(false);
            setEditingReport(null);
          }}
          onSave={() => {
            queryClient.invalidateQueries({ queryKey: ['scheduledReports'] });
            setShowCreateModal(false);
            setEditingReport(null);
          }}
        />
      )}
    </div>
  );
}

function ScheduledReportModal({
  report,
  onClose,
  onSave,
}: {
  report: ScheduledReport | null;
  onClose: () => void;
  onSave: () => void;
}) {
  const [formData, setFormData] = useState({
    name: report?.name || '',
    type: report?.type || 'security_summary',
    schedule: report?.schedule || '0 8 * * *',
    recipients: report?.recipients.join(', ') || '',
    format: report?.format || 'pdf',
    enabled: report?.enabled ?? true,
  });

  const [saving, setSaving] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);

    try {
      const reportData = {
        ...formData,
        recipients: formData.recipients.split(',').map((r) => r.trim()).filter(Boolean),
      };

      if (report) {
        await updateScheduledReport(report.id, reportData);
      } else {
        await createScheduledReport(reportData);
      }

      onSave();
    } catch (error) {
      console.error('Failed to save report:', error);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
      <div className="bg-slate-800 rounded-lg w-full max-w-lg mx-4">
        <div className="p-6 border-b border-slate-700">
          <h3 className="text-lg font-semibold text-white">
            {report ? 'Edit Scheduled Report' : 'Create Scheduled Report'}
          </h3>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="p-6 space-y-4">
            <div>
              <label className="block text-sm text-slate-400 mb-2">Report Name</label>
              <input
                type="text"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                className="input-field w-full"
                placeholder="Daily Security Summary"
                required
              />
            </div>

            <div>
              <label className="block text-sm text-slate-400 mb-2">Report Type</label>
              <select
                value={formData.type}
                onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                className="input-field w-full"
              >
                <option value="security_summary">Security Summary</option>
                <option value="threat_analysis">Threat Analysis</option>
                <option value="compliance">Compliance Report</option>
                <option value="vulnerability">Vulnerability Report</option>
                <option value="network">Network Analysis</option>
                <option value="executive">Executive Summary</option>
              </select>
            </div>

            <div>
              <label className="block text-sm text-slate-400 mb-2">Schedule</label>
              <select
                value={formData.schedule}
                onChange={(e) => setFormData({ ...formData, schedule: e.target.value })}
                className="input-field w-full"
              >
                <option value="0 8 * * *">Daily at 8:00 AM</option>
                <option value="0 0 * * *">Daily at midnight</option>
                <option value="0 9 * * 1">Weekly on Monday</option>
                <option value="0 9 * * 5">Weekly on Friday</option>
                <option value="0 10 1 * *">Monthly on 1st</option>
                <option value="0 10 15 * *">Monthly on 15th</option>
              </select>
            </div>

            <div>
              <label className="block text-sm text-slate-400 mb-2">Recipients (comma-separated)</label>
              <input
                type="text"
                value={formData.recipients}
                onChange={(e) => setFormData({ ...formData, recipients: e.target.value })}
                className="input-field w-full"
                placeholder="admin@gov.np, security@gov.np"
                required
              />
            </div>

            <div>
              <label className="block text-sm text-slate-400 mb-2">Format</label>
              <select
                value={formData.format}
                onChange={(e) => setFormData({ ...formData, format: e.target.value })}
                className="input-field w-full"
              >
                <option value="pdf">PDF</option>
                <option value="xlsx">Excel (XLSX)</option>
                <option value="csv">CSV</option>
                <option value="json">JSON</option>
              </select>
            </div>

            <div className="flex items-center gap-2">
              <input
                type="checkbox"
                id="enabled"
                checked={formData.enabled}
                onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                className="w-4 h-4"
              />
              <label htmlFor="enabled" className="text-sm text-slate-400">
                Enable this scheduled report
              </label>
            </div>
          </div>

          <div className="p-6 border-t border-slate-700 flex justify-end gap-3">
            <button type="button" onClick={onClose} className="btn btn-secondary">
              Cancel
            </button>
            <button type="submit" disabled={saving} className="btn btn-primary flex items-center gap-2">
              {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <CheckCircle className="w-4 h-4" />}
              {report ? 'Update Report' : 'Create Report'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

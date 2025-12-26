import { useQuery, useMutation } from '@tanstack/react-query';
import {
  Monitor,
  Shield,
  CheckCircle,
  XCircle,
  RefreshCw,
  Cpu,
  HardDrive,
  Activity,
} from 'lucide-react';
import {
  getEndpointInfo,
  getSecurityStatus,
  getRunningProcesses,
  detectEndpointThreats,
  getFullAssessment,
} from '../services/api';

export default function EndpointSecurity() {
  const { data: endpointInfo } = useQuery({
    queryKey: ['endpointInfo'],
    queryFn: getEndpointInfo,
    refetchInterval: 60000,
  });

  const { data: securityStatus } = useQuery({
    queryKey: ['securityStatus'],
    queryFn: getSecurityStatus,
    refetchInterval: 60000,
  });

  const { data: processes } = useQuery({
    queryKey: ['processes'],
    queryFn: getRunningProcesses,
    refetchInterval: 30000,
  });

  const { data: threats, refetch: refetchThreats, isLoading: threatLoading } = useQuery({
    queryKey: ['endpointThreats'],
    queryFn: detectEndpointThreats,
  });

  const assessmentMutation = useMutation({
    mutationFn: getFullAssessment,
  });

  const suspiciousProcesses = processes?.processes?.filter((p: any) => p.is_suspicious) || [];
  const totalThreats =
    (threats?.suspicious_processes?.length || 0) +
    (threats?.malware_indicators?.length || 0);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Endpoint Security</h1>
          <p className="text-slate-400 mt-1">
            Monitor workstations, detect malware, and manage security
          </p>
        </div>
        <div className="flex gap-3">
          <button
            onClick={() => refetchThreats()}
            className="btn btn-secondary flex items-center gap-2"
          >
            <RefreshCw className={`w-4 h-4 ${threatLoading ? 'animate-spin' : ''}`} />
            Scan Threats
          </button>
          <button
            onClick={() => assessmentMutation.mutate()}
            disabled={assessmentMutation.isPending}
            className="btn btn-primary flex items-center gap-2"
          >
            <Shield className="w-4 h-4" />
            Full Assessment
          </button>
        </div>
      </div>

      {/* System Info Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <div className="stat-card">
          <div className="flex items-center gap-3 mb-3">
            <Monitor className="w-5 h-5 text-blue-400" />
            <span className="text-slate-400">System</span>
          </div>
          <div className="text-lg font-semibold text-white truncate">
            {endpointInfo?.hostname || 'Unknown'}
          </div>
          <div className="text-sm text-slate-400">{endpointInfo?.os || 'Unknown OS'}</div>
        </div>

        <div className="stat-card">
          <div className="flex items-center gap-3 mb-3">
            <Cpu className="w-5 h-5 text-purple-400" />
            <span className="text-slate-400">Memory Usage</span>
          </div>
          <div className="text-2xl font-bold text-white">
            {endpointInfo?.memory_available_gb
              ? `${(
                  ((endpointInfo.memory_total_gb - endpointInfo.memory_available_gb) /
                    endpointInfo.memory_total_gb) *
                  100
                ).toFixed(0)}%`
              : '0%'}
          </div>
          <div className="w-full bg-slate-700 rounded-full h-2 mt-2">
            <div
              className="bg-purple-500 h-2 rounded-full"
              style={{
                width: `${
                  endpointInfo?.memory_total_gb
                    ? ((endpointInfo.memory_total_gb - endpointInfo.memory_available_gb) /
                        endpointInfo.memory_total_gb) *
                      100
                    : 0
                }%`,
              }}
            />
          </div>
        </div>

        <div className="stat-card">
          <div className="flex items-center gap-3 mb-3">
            <HardDrive className="w-5 h-5 text-green-400" />
            <span className="text-slate-400">Disk Usage</span>
          </div>
          <div className="text-2xl font-bold text-white">
            {endpointInfo?.disk_total_gb
              ? `${(
                  ((endpointInfo.disk_total_gb - endpointInfo.disk_free_gb) /
                    endpointInfo.disk_total_gb) *
                  100
                ).toFixed(0)}%`
              : '0%'}
          </div>
          <div className="w-full bg-slate-700 rounded-full h-2 mt-2">
            <div
              className="bg-green-500 h-2 rounded-full"
              style={{
                width: `${
                  endpointInfo?.disk_total_gb
                    ? ((endpointInfo.disk_total_gb - endpointInfo.disk_free_gb) /
                        endpointInfo.disk_total_gb) *
                      100
                    : 0
                }%`,
              }}
            />
          </div>
        </div>

        <div className="stat-card">
          <div className="flex items-center gap-3 mb-3">
            <Activity className="w-5 h-5 text-orange-400" />
            <span className="text-slate-400">Processes</span>
          </div>
          <div className="text-2xl font-bold text-white">
            {processes?.total || 0}
          </div>
          <div className="text-sm text-red-400">
            {suspiciousProcesses.length} suspicious
          </div>
        </div>
      </div>

      {/* Security Status and Threats */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Security Status */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Security Status</h3>
          </div>
          <div className="card-body space-y-4">
            <SecurityItem
              label="Antivirus"
              status={securityStatus?.antivirus?.installed}
              detail={securityStatus?.antivirus?.name || 'Not installed'}
            />
            <SecurityItem
              label="Firewall"
              status={securityStatus?.firewall_enabled}
              detail={securityStatus?.firewall_enabled ? 'Enabled' : 'Disabled'}
            />
            <SecurityItem
              label="Auto Updates"
              status={securityStatus?.auto_updates}
              detail={securityStatus?.auto_updates ? 'Enabled' : 'Disabled'}
            />
            <SecurityItem
              label="Disk Encryption"
              status={securityStatus?.disk_encryption}
              detail={securityStatus?.disk_encryption ? 'Encrypted' : 'Not encrypted'}
            />
          </div>
        </div>

        {/* Detected Threats */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white">Detected Threats</h3>
            <span className={`badge ${totalThreats > 0 ? 'badge-critical' : 'badge-low'}`}>
              {totalThreats} threats
            </span>
          </div>
          <div className="card-body p-0 max-h-80 overflow-y-auto">
            {threats?.suspicious_processes?.map((proc: any, i: number) => (
              <div key={`proc-${i}`} className="p-4 border-b border-slate-700">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-white font-medium">{proc.name}</span>
                  <span className="badge badge-high">PID: {proc.pid}</span>
                </div>
                <p className="text-xs text-slate-400 truncate">{proc.cmdline}</p>
                <div className="mt-2">
                  <span className="text-xs text-red-400">
                    Risk Score: {(proc.risk_score * 100).toFixed(0)}%
                  </span>
                </div>
              </div>
            ))}
            {threats?.malware_indicators?.map((indicator: any, i: number) => (
              <div key={`malware-${i}`} className="p-4 border-b border-slate-700">
                <div className="flex items-center gap-2 mb-2">
                  <span className="badge badge-critical">{indicator.type}</span>
                  <span className="text-white text-sm">{indicator.reason}</span>
                </div>
                <p className="text-xs text-slate-400 truncate">{indicator.path}</p>
              </div>
            ))}
            {totalThreats === 0 && (
              <div className="p-8 text-center text-slate-500">
                <CheckCircle className="w-12 h-12 mx-auto mb-3 text-green-500" />
                No threats detected
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Running Processes */}
      <div className="card">
        <div className="card-header flex items-center justify-between">
          <h3 className="text-lg font-semibold text-white">Running Processes</h3>
          <span className="text-sm text-slate-400">
            Showing {Math.min(processes?.processes?.length || 0, 50)} of {processes?.total || 0}
          </span>
        </div>
        <div className="overflow-x-auto max-h-96">
          <table className="data-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>Name</th>
                <th>User</th>
                <th>CPU %</th>
                <th>Memory %</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {processes?.processes?.slice(0, 50).map((proc: any) => (
                <tr key={proc.pid} className={proc.is_suspicious ? 'bg-red-500/10' : ''}>
                  <td className="text-slate-400">{proc.pid}</td>
                  <td className="text-white font-medium">{proc.name}</td>
                  <td className="text-slate-400">{proc.username || 'System'}</td>
                  <td>
                    <span
                      className={`${
                        proc.cpu_percent > 50
                          ? 'text-red-400'
                          : proc.cpu_percent > 25
                          ? 'text-yellow-400'
                          : 'text-green-400'
                      }`}
                    >
                      {proc.cpu_percent?.toFixed(1)}%
                    </span>
                  </td>
                  <td>
                    <span
                      className={`${
                        proc.memory_percent > 10
                          ? 'text-red-400'
                          : proc.memory_percent > 5
                          ? 'text-yellow-400'
                          : 'text-green-400'
                      }`}
                    >
                      {proc.memory_percent?.toFixed(1)}%
                    </span>
                  </td>
                  <td>
                    {proc.is_suspicious ? (
                      <span className="badge badge-critical">Suspicious</span>
                    ) : (
                      <span className="badge badge-low">Normal</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Persistence Mechanisms */}
      {threats?.persistence_mechanisms?.length > 0 && (
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Persistence Mechanisms</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Location</th>
                  <th>Details</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {threats.persistence_mechanisms.map((item: any, i: number) => (
                  <tr key={i}>
                    <td className="text-white">{item.type}</td>
                    <td className="text-slate-400 font-mono text-sm">{item.path || item.location}</td>
                    <td className="text-slate-300">{item.name || item.item || '-'}</td>
                    <td>
                      <span className={`badge badge-${item.severity}`}>{item.severity}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function SecurityItem({
  label,
  status,
  detail,
}: {
  label: string;
  status: boolean | undefined;
  detail: string;
}) {
  return (
    <div className="flex items-center justify-between py-3 border-b border-slate-700 last:border-0">
      <div className="flex items-center gap-3">
        {status ? (
          <CheckCircle className="w-5 h-5 text-green-500" />
        ) : (
          <XCircle className="w-5 h-5 text-red-500" />
        )}
        <span className="text-white">{label}</span>
      </div>
      <span className={`text-sm ${status ? 'text-green-400' : 'text-red-400'}`}>
        {detail}
      </span>
    </div>
  );
}

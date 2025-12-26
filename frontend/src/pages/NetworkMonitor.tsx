import { useState, useEffect } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import {
  AlertTriangle,
  RefreshCw,
  Server,
  Globe,
  Activity,
  Wifi,
  Shield,
  Eye,
  Zap,
  ArrowRight,
  Clock,
  HardDrive,
} from 'lucide-react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  AreaChart,
  Area,
} from 'recharts';
import {
  scanNetwork,
  getDiscoveredHosts,
  getActiveConnections,
  getTrafficStats,
  detectNetworkAnomalies,
} from '../services/api';

// Animated counter hook
function useAnimatedCounter(endValue: number, duration: number = 800) {
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (endValue === 0) {
      setCount(0);
      return;
    }

    let startTime: number;
    let animationFrame: number;

    const animate = (currentTime: number) => {
      if (!startTime) startTime = currentTime;
      const progress = Math.min((currentTime - startTime) / duration, 1);
      const easeOutQuart = 1 - Math.pow(1 - progress, 4);
      setCount(Math.floor(easeOutQuart * endValue));

      if (progress < 1) {
        animationFrame = requestAnimationFrame(animate);
      }
    };

    animationFrame = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(animationFrame);
  }, [endValue, duration]);

  return count;
}

export default function NetworkMonitor() {
  const [isScanning, setIsScanning] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const { data: hosts, refetch: refetchHosts } = useQuery({
    queryKey: ['discoveredHosts'],
    queryFn: getDiscoveredHosts,
    refetchInterval: 60000,
  });

  const { data: connections } = useQuery({
    queryKey: ['activeConnections'],
    queryFn: getActiveConnections,
    refetchInterval: 30000,
  });

  const { data: trafficStats } = useQuery({
    queryKey: ['trafficStats'],
    queryFn: () => getTrafficStats(5),
    refetchInterval: 10000,
  });

  const { data: anomalies } = useQuery({
    queryKey: ['networkAnomalies'],
    queryFn: detectNetworkAnomalies,
    refetchInterval: 30000,
  });

  const scanMutation = useMutation({
    mutationFn: scanNetwork,
    onMutate: () => setIsScanning(true),
    onSettled: () => {
      setIsScanning(false);
      refetchHosts();
    },
  });

  const totalAnomalies =
    (anomalies?.anomalies?.length || 0) +
    (anomalies?.ddos_indicators?.length || 0) +
    (anomalies?.exfiltration_indicators?.length || 0);

  // Animated values
  const animatedHosts = useAnimatedCounter(hosts?.count || 0);
  const animatedConnections = useAnimatedCounter(connections?.count || 0);
  const animatedPackets = useAnimatedCounter(Math.floor(trafficStats?.packets_per_second || 0));
  const animatedAnomalies = useAnimatedCounter(totalAnomalies);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className={`flex items-center justify-between transition-all duration-700 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div>
          <h1 className="text-3xl font-bold text-white flex items-center gap-3">
            <div className="p-2 bg-gradient-to-br from-cyan-500/20 to-blue-500/20 rounded-xl">
              <Wifi className="w-8 h-8 text-cyan-400" />
            </div>
            Network Monitor
          </h1>
          <p className="text-slate-400 mt-2">
            Monitor network traffic, detect threats, and analyze connections
          </p>
        </div>
        <button
          onClick={() => scanMutation.mutate()}
          disabled={isScanning}
          className="btn btn-primary flex items-center gap-2 group"
        >
          <RefreshCw className={`w-5 h-5 transition-transform duration-300 ${isScanning ? 'animate-spin' : 'group-hover:rotate-180'}`} />
          {isScanning ? 'Scanning...' : 'Scan Network'}
        </button>
      </div>

      {/* Stats Cards */}
      <div className={`grid grid-cols-1 md:grid-cols-4 gap-6 transition-all duration-700 delay-100 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <StatCard
          title="Discovered Hosts"
          value={animatedHosts}
          icon={Server}
          color="blue"
          subtitle="Active devices"
        />
        <StatCard
          title="Active Connections"
          value={animatedConnections}
          icon={Globe}
          color="green"
          subtitle="Live connections"
        />
        <StatCard
          title="Packets/sec"
          value={animatedPackets}
          icon={Activity}
          color="purple"
          subtitle="Network throughput"
        />
        <StatCard
          title="Anomalies"
          value={animatedAnomalies}
          icon={AlertTriangle}
          color="red"
          subtitle="Detected threats"
          pulse={animatedAnomalies > 0}
        />
      </div>

      {/* Traffic Stats and Anomalies */}
      <div className={`grid grid-cols-1 lg:grid-cols-2 gap-6 transition-all duration-700 delay-200 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        {/* Traffic Overview */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Activity className="w-5 h-5 text-blue-400" />
              Traffic Overview
            </h3>
            <span className="text-xs text-slate-500 flex items-center gap-1">
              <div className="w-1.5 h-1.5 bg-green-400 rounded-full animate-pulse" />
              Live
            </span>
          </div>
          <div className="card-body">
            <div className="space-y-4">
              <TrafficStatRow
                label="Total Packets"
                value={trafficStats?.total_packets?.toLocaleString() || '0'}
                icon={Zap}
              />
              <TrafficStatRow
                label="Total Bytes"
                value={`${((trafficStats?.total_bytes || 0) / 1024 / 1024).toFixed(2)} MB`}
                icon={HardDrive}
              />
              <TrafficStatRow
                label="Unique Sources"
                value={trafficStats?.unique_sources || 0}
                icon={Server}
              />
              <TrafficStatRow
                label="Unique Destinations"
                value={trafficStats?.unique_destinations || 0}
                icon={Globe}
              />
            </div>

            {/* Protocol Distribution */}
            <div className="mt-6">
              <h4 className="text-sm font-medium text-slate-400 mb-4">Protocol Distribution</h4>
              <div className="space-y-3">
                {trafficStats?.protocol_distribution &&
                  Object.entries(trafficStats.protocol_distribution).map(([proto, count]) => {
                    const percentage = Math.min(
                      ((count as number) / (trafficStats?.total_packets || 1)) * 100,
                      100
                    );
                    return (
                      <div key={proto} className="group">
                        <div className="flex items-center justify-between mb-1.5">
                          <span className="text-sm text-slate-300 font-medium">{proto}</span>
                          <span className="text-sm text-slate-400">{count as number} ({percentage.toFixed(1)}%)</span>
                        </div>
                        <div className="h-2 bg-slate-700/50 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-gradient-to-r from-blue-500 to-cyan-400 rounded-full transition-all duration-500 group-hover:from-blue-400 group-hover:to-cyan-300"
                            style={{ width: `${percentage}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
              </div>
            </div>
          </div>
        </div>

        {/* Detected Anomalies */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Shield className="w-5 h-5 text-red-400" />
              Detected Anomalies
            </h3>
            <span className={`badge ${totalAnomalies > 0 ? 'badge-critical pulse' : 'badge-low'}`}>
              {totalAnomalies}
            </span>
          </div>
          <div className="card-body p-0 max-h-96 overflow-y-auto">
            {anomalies?.ddos_indicators?.map((indicator: any, i: number) => (
              <AnomalyItem
                key={`ddos-${i}`}
                type="DDoS"
                severity="critical"
                title={indicator.subtype}
                description={`Packets: ${indicator.packet_count} • Target: ${indicator.target_ip || 'Multiple'}`}
              />
            ))}
            {anomalies?.exfiltration_indicators?.map((indicator: any, i: number) => (
              <AnomalyItem
                key={`exfil-${i}`}
                type="Exfiltration"
                severity="high"
                title={`${indicator.source_ip} → ${indicator.destination_ip}`}
                description={`${indicator.megabytes?.toFixed(2)} MB transferred`}
              />
            ))}
            {anomalies?.anomalies?.map((anomaly: any, i: number) => (
              <AnomalyItem
                key={`anomaly-${i}`}
                type={anomaly.type}
                severity="medium"
                title={anomaly.type}
                description={`Current: ${anomaly.current_value?.toFixed(2)} • Baseline: ${anomaly.baseline_avg?.toFixed(2)}`}
              />
            ))}
            {totalAnomalies === 0 && (
              <div className="p-8 text-center">
                <div className="w-16 h-16 mx-auto mb-4 rounded-full bg-green-500/10 flex items-center justify-center">
                  <Shield className="w-8 h-8 text-green-400" />
                </div>
                <p className="text-slate-400 font-medium">No anomalies detected</p>
                <p className="text-slate-500 text-sm mt-1">Network traffic is normal</p>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Discovered Hosts */}
      <div className={`card transition-all duration-700 delay-300 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div className="card-header flex items-center justify-between">
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <Server className="w-5 h-5 text-blue-400" />
            Discovered Hosts
          </h3>
          <span className="text-sm text-slate-400">{hosts?.count || 0} hosts</span>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>MAC Address</th>
                <th>Hostname</th>
                <th>Open Ports</th>
                <th>Status</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {hosts?.hosts?.map((host: any, i: number) => (
                <tr key={i} className="group">
                  <td className="text-white font-mono group-hover:text-blue-400 transition-colors">{host.ip_address}</td>
                  <td className="text-slate-400 font-mono text-sm">{host.mac_address || 'Unknown'}</td>
                  <td className="text-slate-300">{host.hostname || 'Unknown'}</td>
                  <td>
                    <div className="flex flex-wrap gap-1.5">
                      {host.open_ports?.slice(0, 5).map((port: number) => (
                        <span key={port} className="text-xs bg-slate-700/50 px-2 py-1 rounded-lg text-slate-300 border border-slate-600/50 hover:border-blue-500/50 transition-colors">
                          {port}
                        </span>
                      ))}
                      {host.open_ports?.length > 5 && (
                        <span className="text-xs text-slate-400 self-center">
                          +{host.open_ports.length - 5}
                        </span>
                      )}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        host.is_suspicious ? 'badge-critical pulse' : 'badge-low'
                      }`}
                    >
                      {host.is_suspicious ? 'Suspicious' : 'Normal'}
                    </span>
                  </td>
                  <td className="text-slate-400 text-sm">
                    <div className="flex items-center gap-1.5">
                      <Clock className="w-3.5 h-3.5" />
                      {new Date(host.last_seen).toLocaleString()}
                    </div>
                  </td>
                </tr>
              ))}
              {(!hosts?.hosts || hosts.hosts.length === 0) && (
                <tr>
                  <td colSpan={6} className="text-center py-12">
                    <div className="flex flex-col items-center">
                      <div className="w-16 h-16 rounded-full bg-slate-800/50 flex items-center justify-center mb-4">
                        <Server className="w-8 h-8 text-slate-500" />
                      </div>
                      <p className="text-slate-400 font-medium">No hosts discovered</p>
                      <p className="text-slate-500 text-sm mt-1">Click "Scan Network" to start</p>
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Active Connections */}
      <div className={`card transition-all duration-700 delay-400 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div className="card-header flex items-center justify-between">
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <Globe className="w-5 h-5 text-green-400" />
            Active Connections
          </h3>
          <span className="text-sm text-slate-400">{connections?.count || 0} active</span>
        </div>
        <div className="overflow-x-auto max-h-96">
          <table className="data-table">
            <thead>
              <tr>
                <th>Local Address</th>
                <th></th>
                <th>Remote Address</th>
                <th>Status</th>
                <th>Type</th>
                <th>Process</th>
              </tr>
            </thead>
            <tbody>
              {connections?.connections?.slice(0, 50).map((conn: any, i: number) => (
                <tr key={i} className="group">
                  <td className="text-white font-mono text-sm">{conn.local_address}</td>
                  <td className="text-slate-500">
                    <ArrowRight className="w-4 h-4" />
                  </td>
                  <td className="text-slate-400 font-mono text-sm">
                    {conn.remote_address || '-'}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        conn.status === 'ESTABLISHED'
                          ? 'badge-low'
                          : conn.status === 'LISTEN'
                          ? 'badge-info'
                          : 'badge-medium'
                      }`}
                    >
                      {conn.status}
                    </span>
                  </td>
                  <td className="text-slate-400 uppercase text-xs font-medium">{conn.type}</td>
                  <td className="text-slate-300">{conn.process_name || 'Unknown'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// Stat Card Component
function StatCard({
  title,
  value,
  icon: Icon,
  color,
  subtitle,
  pulse,
}: {
  title: string;
  value: number;
  icon: any;
  color: string;
  subtitle: string;
  pulse?: boolean;
}) {
  const colorClasses: Record<string, string> = {
    blue: 'from-blue-500/20 to-blue-600/10 text-blue-400',
    green: 'from-green-500/20 to-green-600/10 text-green-400',
    purple: 'from-purple-500/20 to-purple-600/10 text-purple-400',
    red: 'from-red-500/20 to-red-600/10 text-red-400',
  };

  const glowClasses: Record<string, string> = {
    blue: 'group-hover:shadow-blue-500/20',
    green: 'group-hover:shadow-green-500/20',
    purple: 'group-hover:shadow-purple-500/20',
    red: 'group-hover:shadow-red-500/20',
  };

  return (
    <div className={`stat-card group hover:shadow-lg ${glowClasses[color]} transition-all duration-500`}>
      <div className="flex items-center gap-4">
        <div className={`p-3 rounded-xl bg-gradient-to-br ${colorClasses[color]} ${pulse ? 'animate-pulse' : ''}`}>
          <Icon className="w-6 h-6" />
        </div>
        <div>
          <div className="text-3xl font-bold text-white group-hover:scale-105 transition-transform origin-left">{value}</div>
          <div className="text-sm text-slate-400 font-medium">{title}</div>
          <div className="text-xs text-slate-500">{subtitle}</div>
        </div>
      </div>
    </div>
  );
}

// Traffic Stat Row
function TrafficStatRow({
  label,
  value,
  icon: Icon,
}: {
  label: string;
  value: string | number;
  icon: any;
}) {
  return (
    <div className="flex justify-between items-center p-3 rounded-lg bg-slate-800/30 hover:bg-slate-800/50 transition-colors">
      <div className="flex items-center gap-3">
        <Icon className="w-4 h-4 text-slate-400" />
        <span className="text-slate-400">{label}</span>
      </div>
      <span className="text-white font-medium">{value}</span>
    </div>
  );
}

// Anomaly Item
function AnomalyItem({
  type,
  severity,
  title,
  description,
}: {
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
}) {
  const severityClasses: Record<string, string> = {
    critical: 'badge-critical',
    high: 'badge-high',
    medium: 'badge-medium',
    low: 'badge-low',
  };

  const borderColors: Record<string, string> = {
    critical: 'border-l-red-500',
    high: 'border-l-orange-500',
    medium: 'border-l-yellow-500',
    low: 'border-l-green-500',
  };

  return (
    <div className={`p-4 border-b border-l-4 border-slate-700/50 ${borderColors[severity]} hover:bg-slate-800/30 transition-colors`}>
      <div className="flex items-center gap-2 mb-2">
        <span className={`badge ${severityClasses[severity]}`}>{type}</span>
        <span className="text-sm text-white font-medium">{title}</span>
      </div>
      <p className="text-xs text-slate-400">{description}</p>
    </div>
  );
}

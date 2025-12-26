import { useQuery } from '@tanstack/react-query';
import { useState, useEffect } from 'react';
import {
  AlertTriangle,
  Shield,
  Activity,
  Monitor,
  TrendingUp,
  TrendingDown,
  Clock,
  AlertCircle,
  Zap,
  Eye,
  Target,
  Waves,
} from 'lucide-react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  AreaChart,
  Area,
} from 'recharts';
import {
  getDashboardSummary,
  getRecentAlerts,
  getSecurityTrends,
  getThreatPredictions,
  getDashboardSummaryDb,
  getAlertsDb,
} from '../services/api';

const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#22c55e',
};

// Animated counter hook
function useAnimatedCounter(endValue: number, duration: number = 1000) {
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

// Loading skeleton component
function StatCardSkeleton() {
  return (
    <div className="stat-card">
      <div className="flex items-center justify-between mb-4">
        <div className="skeleton w-12 h-12 rounded-lg" />
        <div className="skeleton w-16 h-6 rounded-md" />
      </div>
      <div className="skeleton w-24 h-9 rounded-md mb-2" />
      <div className="skeleton w-20 h-4 rounded-md" />
    </div>
  );
}

function ChartSkeleton() {
  return (
    <div className="card">
      <div className="card-header">
        <div className="skeleton w-40 h-6 rounded-md" />
      </div>
      <div className="card-body">
        <div className="h-64 flex items-center justify-center">
          <div className="skeleton w-full h-full rounded-lg" />
        </div>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  // Use database summary for real data from populated database
  const { data: dbSummary, isLoading: isLoadingDbSummary } = useQuery({
    queryKey: ['dashboardSummaryDb'],
    queryFn: getDashboardSummaryDb,
    refetchInterval: 30000,
  });

  // Fallback to real-time summary
  const { data: summary, isLoading: isLoadingSummary } = useQuery({
    queryKey: ['dashboardSummary'],
    queryFn: getDashboardSummary,
    refetchInterval: 30000,
  });

  // Use database alerts for real data
  const { data: dbAlerts, isLoading: isLoadingAlerts } = useQuery({
    queryKey: ['alertsDb'],
    queryFn: () => getAlertsDb({ page: 1, per_page: 10 }),
    refetchInterval: 30000,
  });

  const { data: alerts } = useQuery({
    queryKey: ['recentAlerts'],
    queryFn: () => getRecentAlerts({ limit: 10 }),
    refetchInterval: 30000,
  });

  // Merge summaries - prefer database summary when available
  const effectiveSummary = dbSummary || summary;

  const { data: trends, isLoading: isLoadingTrends } = useQuery({
    queryKey: ['securityTrends'],
    queryFn: () => getSecurityTrends(24),
    refetchInterval: 60000,
  });

  const { data: predictions, isLoading: isLoadingPredictions } = useQuery({
    queryKey: ['threatPredictions'],
    queryFn: getThreatPredictions,
    refetchInterval: 60000,
  });

  // Animated counters
  const totalAlerts = useAnimatedCounter(effectiveSummary?.total_alerts || 0);
  const criticalAlerts = useAnimatedCounter(effectiveSummary?.critical_alerts || 0);
  const activeThreats = useAnimatedCounter(effectiveSummary?.active_threat_indicators || effectiveSummary?.active_threats || 0);

  // Transform trends data for charts
  const trendChartData = trends?.events_by_hour
    ? Object.entries(trends.events_by_hour).map(([hour, count]) => ({
        hour: hour.split(' ')[1] || hour,
        events: count as number,
      }))
    : [];

  const severityData = trends?.events_by_severity
    ? Object.entries(trends.events_by_severity).map(([severity, count]) => ({
        name: severity,
        value: count as number,
        color: SEVERITY_COLORS[severity as keyof typeof SEVERITY_COLORS] || '#6b7280',
      }))
    : [];

  const categoryData = trends?.events_by_category
    ? Object.entries(trends.events_by_category).map(([category, count]) => ({
        name: category,
        count: count as number,
      }))
    : [];

  const isLoading = isLoadingDbSummary && isLoadingSummary;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className={`flex items-center justify-between transition-all duration-700 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div>
          <h1 className="text-3xl font-bold text-white flex items-center gap-3">
            <div className="p-2 bg-gradient-to-br from-blue-500/20 to-purple-500/20 rounded-xl">
              <Activity className="w-8 h-8 text-blue-400" />
            </div>
            Security Dashboard
          </h1>
          <p className="text-slate-400 mt-2">Real-time security monitoring and threat analysis</p>
        </div>
        <div className="flex items-center gap-3 px-4 py-2 bg-slate-800/50 rounded-xl border border-slate-700/50">
          <div className="relative">
            <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
            <div className="absolute inset-0 w-2 h-2 bg-green-500 rounded-full animate-ping opacity-50" />
          </div>
          <Clock className="w-4 h-4 text-slate-400" />
          <span className="text-sm text-slate-300">{new Date().toLocaleTimeString()}</span>
        </div>
      </div>

      {/* Primary Stats Grid */}
      <div className={`dashboard-grid transition-all duration-700 delay-100 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        {isLoading ? (
          <>
            <StatCardSkeleton />
            <StatCardSkeleton />
            <StatCardSkeleton />
            <StatCardSkeleton />
          </>
        ) : (
          <>
            <StatCard
              title="Total Alerts"
              value={totalAlerts}
              icon={AlertTriangle}
              trend={+12}
              color="blue"
              glowColor="blue"
            />
            <StatCard
              title="Critical Alerts"
              value={criticalAlerts}
              icon={AlertCircle}
              trend={-5}
              color="red"
              glowColor="red"
              pulse={criticalAlerts > 0}
            />
            <StatCard
              title="Active Threats"
              value={activeThreats}
              icon={Shield}
              trend={+3}
              color="orange"
              glowColor="orange"
            />
            <StatCard
              title="Risk Score"
              value={effectiveSummary?.risk_score !== undefined
                ? (effectiveSummary.risk_score > 1 ? effectiveSummary.risk_score : Math.round(effectiveSummary.risk_score * 100)) + '%'
                : '0%'
              }
              icon={Target}
              trend={-8}
              color="green"
              glowColor="green"
            />
          </>
        )}
      </div>

      {/* Secondary Stats */}
      {dbSummary && (
        <div className={`dashboard-grid transition-all duration-700 delay-200 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
          <MiniStatCard
            title="Network Devices"
            value={dbSummary.total_network_devices || 0}
            icon={Waves}
            color="cyan"
          />
          <MiniStatCard
            title="Endpoints"
            value={dbSummary.total_endpoints || 0}
            icon={Monitor}
            color="green"
          />
          <MiniStatCard
            title="Vulnerabilities"
            value={dbSummary.total_vulnerabilities || 0}
            icon={AlertCircle}
            color="amber"
          />
          <MiniStatCard
            title="Open Incidents"
            value={dbSummary.open_incidents || 0}
            icon={Zap}
            color="rose"
          />
        </div>
      )}

      {/* Charts Row */}
      <div className={`grid grid-cols-1 lg:grid-cols-2 gap-6 transition-all duration-700 delay-300 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        {/* Events Timeline */}
        {isLoadingTrends ? (
          <ChartSkeleton />
        ) : (
          <div className="card group">
            <div className="card-header flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                <Activity className="w-5 h-5 text-blue-400" />
                Events Timeline (24h)
              </h3>
              <span className="text-xs text-slate-500">Live data</span>
            </div>
            <div className="card-body">
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendChartData}>
                    <defs>
                      <linearGradient id="colorEvents" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="hour" stroke="#64748b" fontSize={12} />
                    <YAxis stroke="#64748b" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'rgba(15, 23, 42, 0.95)',
                        border: '1px solid rgba(59, 130, 246, 0.2)',
                        borderRadius: '12px',
                        backdropFilter: 'blur(10px)',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="events"
                      stroke="#3b82f6"
                      strokeWidth={2}
                      fill="url(#colorEvents)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        )}

        {/* Severity Distribution */}
        {isLoadingTrends ? (
          <ChartSkeleton />
        ) : (
          <div className="card">
            <div className="card-header flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-orange-400" />
                Alerts by Severity
              </h3>
            </div>
            <div className="card-body">
              <div className="h-64 flex items-center justify-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityData}
                      cx="50%"
                      cy="50%"
                      innerRadius={60}
                      outerRadius={100}
                      paddingAngle={3}
                      dataKey="value"
                    >
                      {severityData.map((entry, index) => (
                        <Cell
                          key={`cell-${index}`}
                          fill={entry.color}
                          className="transition-all duration-300 hover:opacity-80"
                        />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'rgba(15, 23, 42, 0.95)',
                        border: '1px solid rgba(59, 130, 246, 0.2)',
                        borderRadius: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-center gap-6 mt-4">
                {severityData.map((item) => (
                  <div key={item.name} className="flex items-center gap-2 group cursor-pointer">
                    <div
                      className="w-3 h-3 rounded-full transition-transform group-hover:scale-125"
                      style={{ backgroundColor: item.color, boxShadow: `0 0 10px ${item.color}40` }}
                    />
                    <span className="text-sm text-slate-400 capitalize group-hover:text-white transition-colors">{item.name}</span>
                    <span className="text-sm font-semibold text-white">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Alerts and Predictions */}
      <div className={`grid grid-cols-1 lg:grid-cols-2 gap-6 transition-all duration-700 delay-400 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        {/* Recent Alerts */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Eye className="w-5 h-5 text-red-400" />
              Recent Alerts
            </h3>
            <span className="badge badge-critical pulse">
              {dbAlerts?.meta?.total_items || alerts?.count || 0} total
            </span>
          </div>
          <div className="card-body p-0">
            <div className="max-h-96 overflow-y-auto">
              {isLoadingAlerts ? (
                <div className="space-y-3 p-4">
                  {[...Array(5)].map((_, i) => (
                    <div key={i} className="flex items-center justify-between p-3 rounded-lg bg-slate-800/30">
                      <div className="flex items-center gap-3">
                        <div className="skeleton w-2 h-2 rounded-full" />
                        <div>
                          <div className="skeleton w-40 h-4 rounded mb-1" />
                          <div className="skeleton w-24 h-3 rounded" />
                        </div>
                      </div>
                      <div className="skeleton w-16 h-6 rounded-full" />
                    </div>
                  ))}
                </div>
              ) : (
                <>
                  {/* Show database alerts first if available */}
                  {dbAlerts?.data?.slice(0, 8).map((alert: any, index: number) => (
                    <AlertItem key={`db-${index}`} alert={alert} index={index} />
                  ))}
                  {/* Fallback to real-time alerts */}
                  {!dbAlerts?.data?.length && alerts?.alerts?.slice(0, 8).map((alert: any, index: number) => (
                    <AlertItem key={index} alert={alert} index={index} isRealtime />
                  ))}
                  {(!dbAlerts?.data?.length && (!alerts?.alerts || alerts.alerts.length === 0)) && (
                    <div className="p-8 text-center">
                      <div className="w-16 h-16 mx-auto mb-4 rounded-full bg-slate-800/50 flex items-center justify-center">
                        <Shield className="w-8 h-8 text-green-400" />
                      </div>
                      <p className="text-slate-400 font-medium">No recent alerts</p>
                      <p className="text-slate-500 text-sm mt-1">Your systems are secure</p>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>

        {/* Threat Predictions */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Zap className="w-5 h-5 text-purple-400" />
              AI Threat Predictions
            </h3>
            <span className="text-xs text-purple-400 flex items-center gap-1">
              <div className="w-1.5 h-1.5 bg-purple-400 rounded-full animate-pulse" />
              Powered by ML
            </span>
          </div>
          <div className="card-body p-0">
            <div className="max-h-96 overflow-y-auto">
              {isLoadingPredictions ? (
                <div className="space-y-3 p-4">
                  {[...Array(3)].map((_, i) => (
                    <div key={i} className="p-4 border-b border-slate-700/50">
                      <div className="skeleton w-32 h-5 rounded mb-2" />
                      <div className="skeleton w-full h-3 rounded mb-3" />
                      <div className="flex gap-2">
                        <div className="skeleton w-20 h-6 rounded" />
                        <div className="skeleton w-20 h-6 rounded" />
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <>
                  {predictions?.predictions?.slice(0, 5).map((pred: any, index: number) => (
                    <PredictionItem key={index} prediction={pred} index={index} />
                  ))}
                  {(!predictions?.predictions || predictions.predictions.length === 0) && (
                    <div className="p-8 text-center">
                      <div className="w-16 h-16 mx-auto mb-4 rounded-full bg-slate-800/50 flex items-center justify-center">
                        <Zap className="w-8 h-8 text-purple-400" />
                      </div>
                      <p className="text-slate-400 font-medium">No threat predictions</p>
                      <p className="text-slate-500 text-sm mt-1">AI analysis in progress</p>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Events by Category */}
      <div className={`card transition-all duration-700 delay-500 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div className="card-header">
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <Activity className="w-5 h-5 text-cyan-400" />
            Events by Category
          </h3>
        </div>
        <div className="card-body">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryData} layout="vertical">
                <defs>
                  <linearGradient id="colorBar" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stopColor="#3b82f6" stopOpacity={1}/>
                    <stop offset="100%" stopColor="#8b5cf6" stopOpacity={1}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#64748b" fontSize={12} />
                <YAxis dataKey="name" type="category" stroke="#64748b" fontSize={12} width={120} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: 'rgba(15, 23, 42, 0.95)',
                    border: '1px solid rgba(59, 130, 246, 0.2)',
                    borderRadius: '12px',
                  }}
                />
                <Bar
                  dataKey="count"
                  fill="url(#colorBar)"
                  radius={[0, 8, 8, 0]}
                  className="transition-all duration-300"
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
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
  trend,
  color,
  glowColor,
  pulse,
}: {
  title: string;
  value: string | number;
  icon: any;
  trend: number;
  color: string;
  glowColor: string;
  pulse?: boolean;
}) {
  const colorClasses: Record<string, string> = {
    blue: 'from-blue-500/20 to-blue-600/10 text-blue-400',
    red: 'from-red-500/20 to-red-600/10 text-red-400',
    orange: 'from-orange-500/20 to-orange-600/10 text-orange-400',
    green: 'from-green-500/20 to-green-600/10 text-green-400',
  };

  const glowClasses: Record<string, string> = {
    blue: 'shadow-blue-500/20',
    red: 'shadow-red-500/20',
    orange: 'shadow-orange-500/20',
    green: 'shadow-green-500/20',
  };

  return (
    <div className={`stat-card group hover:shadow-lg ${glowClasses[glowColor]} transition-all duration-500`}>
      <div className="flex items-center justify-between mb-4">
        <div className={`p-3 rounded-xl bg-gradient-to-br ${colorClasses[color]} ${pulse ? 'animate-pulse' : ''}`}>
          <Icon className="w-6 h-6" />
        </div>
        <div className={`flex items-center gap-1 text-sm px-2 py-1 rounded-lg ${trend >= 0 ? 'text-red-400 bg-red-500/10' : 'text-green-400 bg-green-500/10'}`}>
          {trend >= 0 ? <TrendingUp className="w-4 h-4" /> : <TrendingDown className="w-4 h-4" />}
          <span className="font-medium">{Math.abs(trend)}%</span>
        </div>
      </div>
      <div className="text-3xl font-bold text-white mb-1 group-hover:scale-105 transition-transform origin-left">{value}</div>
      <div className="text-sm text-slate-400 font-medium uppercase tracking-wide">{title}</div>
    </div>
  );
}

// Mini Stat Card
function MiniStatCard({
  title,
  value,
  icon: Icon,
  color,
}: {
  title: string;
  value: number;
  icon: any;
  color: string;
}) {
  const colorClasses: Record<string, string> = {
    cyan: 'text-cyan-400 bg-cyan-500/10',
    green: 'text-green-400 bg-green-500/10',
    amber: 'text-amber-400 bg-amber-500/10',
    rose: 'text-rose-400 bg-rose-500/10',
  };

  const animatedValue = useAnimatedCounter(value);

  return (
    <div className="card p-4 flex items-center gap-4 group hover:border-slate-600/50 transition-all">
      <div className={`p-3 rounded-xl ${colorClasses[color]}`}>
        <Icon className="w-5 h-5" />
      </div>
      <div>
        <div className="text-2xl font-bold text-white group-hover:scale-105 transition-transform origin-left">{animatedValue}</div>
        <div className="text-xs text-slate-400 font-medium">{title}</div>
      </div>
    </div>
  );
}

// Alert Item Component
function AlertItem({ alert, index, isRealtime }: { alert: any; index: number; isRealtime?: boolean }) {
  const severityColors: Record<string, string> = {
    critical: 'bg-red-500',
    high: 'bg-orange-500',
    medium: 'bg-yellow-500',
    low: 'bg-green-500',
  };

  return (
    <div
      className={`alert-item ${alert.severity}`}
      style={{ animationDelay: `${index * 50}ms` }}
    >
      <div className="flex items-center gap-3">
        <div className={`w-2.5 h-2.5 rounded-full ${severityColors[alert.severity] || 'bg-gray-500'} ${alert.severity === 'critical' ? 'animate-pulse' : ''}`} />
        <div>
          <p className="text-sm font-medium text-white">
            {isRealtime ? (alert.action || 'Security Event') : (alert.title || 'Security Alert')}
          </p>
          <p className="text-xs text-slate-400">
            {alert.source_ip || 'Unknown'} • {isRealtime ? alert.category : (alert.alert_type || 'unknown')}
          </p>
        </div>
      </div>
      <span className={`badge badge-${alert.severity}`}>
        {alert.severity}
      </span>
    </div>
  );
}

// Prediction Item Component
function PredictionItem({ prediction, index }: { prediction: any; index: number }) {
  const probabilityColor = prediction.probability > 0.7
    ? 'text-red-400'
    : prediction.probability > 0.5
    ? 'text-orange-400'
    : 'text-yellow-400';

  const probabilityBg = prediction.probability > 0.7
    ? 'bg-red-500/10'
    : prediction.probability > 0.5
    ? 'bg-orange-500/10'
    : 'bg-yellow-500/10';

  return (
    <div
      className="p-4 border-b border-slate-700/50 hover:bg-slate-800/30 transition-colors"
      style={{ animationDelay: `${index * 50}ms` }}
    >
      <div className="flex items-center justify-between mb-2">
        <span className="text-sm font-semibold text-white">{prediction.type}</span>
        <span className={`text-lg font-bold ${probabilityColor} px-2 py-1 rounded-lg ${probabilityBg}`}>
          {(prediction.probability * 100).toFixed(0)}%
        </span>
      </div>
      <p className="text-xs text-slate-400 mb-3">
        Target: <span className="text-slate-300">{prediction.target}</span> • Timeframe: <span className="text-slate-300">{prediction.timeframe}</span>
      </p>
      <div className="flex flex-wrap gap-1.5">
        {prediction.risk_factors?.slice(0, 2).map((factor: string, i: number) => (
          <span key={i} className="text-xs bg-slate-700/50 px-2 py-1 rounded-lg text-slate-300 border border-slate-600/50">
            {factor.length > 45 ? factor.substring(0, 45) + '...' : factor}
          </span>
        ))}
      </div>
    </div>
  );
}

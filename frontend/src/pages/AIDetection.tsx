import { useState, useEffect } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import {
  Brain,
  TrendingUp,
  AlertTriangle,
  Target,
  Activity,
  Clock,
  Zap,
  Eye,
  Shield,
  Cpu,
  Database,
  RefreshCw,
  BarChart3,
} from 'lucide-react';
import {
  Tooltip,
  ResponsiveContainer,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
} from 'recharts';
import { getAIThreatSummary, getThreatPredictions, getRiskForecast, detectAnomalies, runPrediction } from '../services/api';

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

export default function AIDetection() {
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const { data: threatSummary, refetch: refetchSummary } = useQuery({
    queryKey: ['aiThreatSummary'],
    queryFn: () => getAIThreatSummary(24),
    refetchInterval: 60000,
  });

  const { data: predictions, refetch: refetchPredictions } = useQuery({
    queryKey: ['threatPredictions'],
    queryFn: getThreatPredictions,
    refetchInterval: 60000,
  });

  const { data: forecast } = useQuery({
    queryKey: ['riskForecast'],
    queryFn: () => getRiskForecast(7),
    refetchInterval: 60000,
  });

  const runMutation = useMutation({
    mutationFn: async () => {
      setIsAnalyzing(true);
      try {
        await detectAnomalies();
        await runPrediction({});
        await refetchSummary();
        await refetchPredictions();
      } finally {
        setIsAnalyzing(false);
      }
    },
  });

  const radarData = threatSummary?.by_type
    ? Object.entries(threatSummary.by_type).map(([type, count]) => ({
        subject: type,
        value: count as number,
        fullMark: Math.max(...Object.values(threatSummary.by_type as Record<string, number>)) || 10,
      }))
    : [];

  // Animated values
  const animatedDetections = useAnimatedCounter(threatSummary?.total_detections || 0);
  const animatedCritical = useAnimatedCounter(threatSummary?.by_severity?.critical || 0);
  const animatedRiskScore = useAnimatedCounter(Math.round((forecast?.overall_risk_score || 0) * 100));

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className={`flex items-center justify-between transition-all duration-700 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div>
          <h1 className="text-3xl font-bold text-white flex items-center gap-3">
            <div className="relative">
              <div className="p-2 bg-gradient-to-br from-purple-500/20 to-pink-500/20 rounded-xl">
                <Brain className="w-8 h-8 text-purple-400" />
              </div>
              <div className="absolute -top-1 -right-1 w-3 h-3 bg-purple-400 rounded-full animate-ping" />
              <div className="absolute -top-1 -right-1 w-3 h-3 bg-purple-400 rounded-full" />
            </div>
            AI-Powered Detection
          </h1>
          <p className="text-slate-400 mt-2">
            Machine learning anomaly detection and threat prediction
          </p>
        </div>
        <button
          onClick={() => runMutation.mutate()}
          disabled={isAnalyzing}
          className="btn btn-primary flex items-center gap-2 group"
        >
          {isAnalyzing ? (
            <>
              <Cpu className="w-5 h-5 animate-spin" />
              Analyzing...
            </>
          ) : (
            <>
              <Zap className="w-5 h-5 transition-transform group-hover:scale-110" />
              Run Analysis
            </>
          )}
        </button>
      </div>

      {/* AI Status Banner */}
      <div className={`card bg-gradient-to-r from-purple-900/30 via-slate-900/80 to-pink-900/30 border-purple-500/30 overflow-hidden transition-all duration-700 delay-100 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div className="absolute inset-0 bg-gradient-to-r from-purple-500/5 via-transparent to-pink-500/5" />
        <div className="card-body relative flex items-center justify-between flex-wrap gap-4">
          <div className="flex items-center gap-6">
            <div className="relative">
              <div className="w-16 h-16 rounded-xl bg-gradient-to-br from-purple-500/20 to-pink-500/20 flex items-center justify-center">
                <Database className="w-8 h-8 text-purple-400" />
              </div>
              <div className="absolute -bottom-1 -right-1 w-5 h-5 rounded-full bg-green-500 flex items-center justify-center border-2 border-slate-900">
                <div className="w-2 h-2 bg-white rounded-full" />
              </div>
            </div>
            <div>
              <h3 className="text-lg font-semibold text-white">AI Models Active</h3>
              <p className="text-sm text-slate-400 mt-1">
                Ensemble detection: Isolation Forest, Random Forest, One-Class SVM
              </p>
            </div>
          </div>
          <div className="flex items-center gap-8">
            <StatusIndicator label="Model Status" value="Online" status="success" />
            <StatusIndicator label="Last Update" value="2 min ago" status="neutral" />
            <StatusIndicator label="Accuracy" value="94%" status="success" />
          </div>
        </div>
      </div>

      {/* Stats */}
      <div className={`grid grid-cols-1 md:grid-cols-4 gap-6 transition-all duration-700 delay-200 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <StatCard
          title="Total Detections"
          value={animatedDetections}
          icon={AlertTriangle}
          color="red"
          description="Last 24 hours"
        />
        <StatCard
          title="Critical"
          value={animatedCritical}
          icon={Target}
          color="orange"
          description="High priority"
          pulse={animatedCritical > 0}
        />
        <StatCard
          title="Risk Level"
          value={forecast?.risk_level || 'Unknown'}
          icon={Activity}
          color="purple"
          description="Current status"
          valueColor={
            forecast?.risk_level === 'critical'
              ? 'text-red-400'
              : forecast?.risk_level === 'high'
              ? 'text-orange-400'
              : forecast?.risk_level === 'medium'
              ? 'text-yellow-400'
              : 'text-green-400'
          }
        />
        <StatCard
          title="Risk Score"
          value={`${animatedRiskScore}%`}
          icon={TrendingUp}
          color="blue"
          description="Overall threat level"
        />
      </div>

      {/* Charts */}
      <div className={`grid grid-cols-1 lg:grid-cols-2 gap-6 transition-all duration-700 delay-300 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        {/* Detection Types Radar */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <BarChart3 className="w-5 h-5 text-purple-400" />
              Detection by Type
            </h3>
          </div>
          <div className="card-body">
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={radarData}>
                  <PolarGrid stroke="#1e293b" />
                  <PolarAngleAxis dataKey="subject" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                  <PolarRadiusAxis stroke="#1e293b" tick={{ fill: '#64748b', fontSize: 10 }} />
                  <Radar
                    name="Detections"
                    dataKey="value"
                    stroke="#8b5cf6"
                    fill="#8b5cf6"
                    fillOpacity={0.3}
                    strokeWidth={2}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'rgba(15, 23, 42, 0.95)',
                      border: '1px solid rgba(139, 92, 246, 0.3)',
                      borderRadius: '12px',
                    }}
                  />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Severity Distribution */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Activity className="w-5 h-5 text-orange-400" />
              Severity Distribution
            </h3>
          </div>
          <div className="card-body">
            <div className="space-y-5">
              {['critical', 'high', 'medium', 'low'].map((severity, index) => {
                const count = threatSummary?.by_severity?.[severity] || 0;
                const total = threatSummary?.total_detections || 1;
                const percentage = (count / total) * 100;
                const colors = {
                  critical: 'from-red-500 to-red-600',
                  high: 'from-orange-500 to-orange-600',
                  medium: 'from-yellow-500 to-yellow-600',
                  low: 'from-green-500 to-green-600',
                };
                const textColors = {
                  critical: 'text-red-400',
                  high: 'text-orange-400',
                  medium: 'text-yellow-400',
                  low: 'text-green-400',
                };
                return (
                  <div key={severity} className="group">
                    <div className="flex justify-between mb-2">
                      <span className={`text-sm font-medium capitalize ${textColors[severity as keyof typeof textColors]}`}>
                        {severity}
                      </span>
                      <span className="text-sm text-white font-medium">
                        {count} <span className="text-slate-400">({percentage.toFixed(1)}%)</span>
                      </span>
                    </div>
                    <div className="w-full bg-slate-700/50 rounded-full h-2.5 overflow-hidden">
                      <div
                        className={`bg-gradient-to-r ${colors[severity as keyof typeof colors]} h-full rounded-full transition-all duration-700 group-hover:opacity-80`}
                        style={{ width: `${percentage}%`, transitionDelay: `${index * 100}ms` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Predictions */}
      <div className={`card transition-all duration-700 delay-400 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        <div className="card-header flex items-center justify-between">
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <Target className="w-5 h-5 text-purple-400" />
            Threat Predictions
          </h3>
          <span className="text-xs text-purple-400 flex items-center gap-1">
            <div className="w-1.5 h-1.5 bg-purple-400 rounded-full animate-pulse" />
            AI-Generated
          </span>
        </div>
        <div className="card-body p-0 max-h-96 overflow-y-auto">
          {predictions?.predictions?.length > 0 ? (
            <div className="divide-y divide-slate-700/50">
              {predictions.predictions.map((pred: any, i: number) => (
                <PredictionItem key={i} prediction={pred} index={i} />
              ))}
            </div>
          ) : (
            <EmptyState
              icon={Target}
              title="No Predictions Available"
              description="Run analysis to generate threat predictions"
            />
          )}
        </div>
      </div>

      {/* Top Entities and MITRE */}
      <div className={`grid grid-cols-1 lg:grid-cols-2 gap-6 transition-all duration-700 delay-500 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
        {/* Top Affected Entities */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Eye className="w-5 h-5 text-blue-400" />
              Top Affected Entities
            </h3>
          </div>
          <div className="card-body p-0 max-h-80 overflow-y-auto">
            {threatSummary?.top_entities && Object.keys(threatSummary.top_entities).length > 0 ? (
              <div className="divide-y divide-slate-700/50">
                {Object.entries(threatSummary.top_entities).map(([entity, count], i) => (
                  <div key={i} className="p-4 flex items-center justify-between hover:bg-slate-800/30 transition-colors">
                    <span className="text-white font-mono text-sm">{entity}</span>
                    <span className="badge badge-medium">{count as number} detections</span>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState
                icon={Eye}
                title="No Entity Data"
                description="No entities have been flagged"
              />
            )}
          </div>
        </div>

        {/* MITRE ATT&CK Mapping */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Shield className="w-5 h-5 text-red-400" />
              MITRE ATT&CK Mapping
            </h3>
          </div>
          <div className="card-body p-0 max-h-80 overflow-y-auto">
            {threatSummary?.mitre_techniques &&
            Object.keys(threatSummary.mitre_techniques).length > 0 ? (
              <div className="divide-y divide-slate-700/50">
                {Object.entries(threatSummary.mitre_techniques).map(([technique, count], i) => (
                  <div key={i} className="p-4 flex items-center justify-between hover:bg-slate-800/30 transition-colors group">
                    <span className="text-slate-300 text-sm group-hover:text-white transition-colors">{technique}</span>
                    <span className="badge badge-high">{count as number}</span>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState
                icon={Shield}
                title="No MITRE Mappings"
                description="No techniques have been mapped"
              />
            )}
          </div>
        </div>
      </div>

      {/* Risk Forecast */}
      {forecast?.recommendations && forecast.recommendations.length > 0 && (
        <div className={`card transition-all duration-700 delay-600 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-4'}`}>
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Zap className="w-5 h-5 text-blue-400" />
              AI Recommendations
            </h3>
            <span className="badge badge-info">{forecast.recommendations.length} actions</span>
          </div>
          <div className="card-body">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {forecast.recommendations.map((rec: string, i: number) => (
                <div key={i} className="p-4 bg-slate-800/50 rounded-xl border border-slate-700/50 hover:border-blue-500/30 transition-all hover:bg-slate-800/70 group">
                  <div className="flex items-start gap-3">
                    <div className="w-8 h-8 bg-blue-500/20 rounded-lg flex items-center justify-center flex-shrink-0 group-hover:bg-blue-500/30 transition-colors">
                      <span className="text-blue-400 font-bold text-sm">{i + 1}</span>
                    </div>
                    <p className="text-sm text-slate-300 group-hover:text-white transition-colors">{rec}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// Status Indicator
function StatusIndicator({
  label,
  value,
  status,
}: {
  label: string;
  value: string;
  status: 'success' | 'warning' | 'error' | 'neutral';
}) {
  const statusColors = {
    success: 'text-green-400',
    warning: 'text-yellow-400',
    error: 'text-red-400',
    neutral: 'text-slate-400',
  };

  return (
    <div className="text-center">
      <p className="text-xs text-slate-500 mb-1">{label}</p>
      <p className={`text-sm font-semibold ${statusColors[status]}`}>{value}</p>
    </div>
  );
}

// Stat Card
function StatCard({
  title,
  value,
  icon: Icon,
  color,
  description,
  pulse,
  valueColor,
}: {
  title: string;
  value: number | string;
  icon: any;
  color: string;
  description: string;
  pulse?: boolean;
  valueColor?: string;
}) {
  const colorClasses: Record<string, string> = {
    red: 'from-red-500/20 to-red-600/10 text-red-400',
    orange: 'from-orange-500/20 to-orange-600/10 text-orange-400',
    purple: 'from-purple-500/20 to-purple-600/10 text-purple-400',
    blue: 'from-blue-500/20 to-blue-600/10 text-blue-400',
  };

  const glowClasses: Record<string, string> = {
    red: 'group-hover:shadow-red-500/20',
    orange: 'group-hover:shadow-orange-500/20',
    purple: 'group-hover:shadow-purple-500/20',
    blue: 'group-hover:shadow-blue-500/20',
  };

  return (
    <div className={`stat-card group hover:shadow-lg ${glowClasses[color]} transition-all duration-500`}>
      <div className="flex items-center gap-4">
        <div className={`p-3 rounded-xl bg-gradient-to-br ${colorClasses[color]} ${pulse ? 'animate-pulse' : ''}`}>
          <Icon className="w-6 h-6" />
        </div>
        <div>
          <div className={`text-3xl font-bold capitalize group-hover:scale-105 transition-transform origin-left ${valueColor || 'text-white'}`}>
            {value}
          </div>
          <div className="text-sm text-slate-400 font-medium">{title}</div>
          <div className="text-xs text-slate-500">{description}</div>
        </div>
      </div>
    </div>
  );
}

// Prediction Item
function PredictionItem({ prediction, index }: { prediction: any; index: number }) {
  const probability = (prediction.probability * 100).toFixed(0);
  const probNum = parseFloat(probability);

  const probabilityColor = probNum > 70
    ? 'text-red-400 bg-red-500/10'
    : probNum > 50
    ? 'text-orange-400 bg-orange-500/10'
    : 'text-yellow-400 bg-yellow-500/10';

  return (
    <div
      className="p-4 hover:bg-slate-800/30 transition-colors animate-fade-in"
      style={{ animationDelay: `${index * 50}ms` }}
    >
      <div className="flex items-start justify-between mb-3">
        <div>
          <h4 className="text-white font-medium flex items-center gap-2">
            <Target className="w-4 h-4 text-purple-400" />
            {prediction.type}
          </h4>
          <p className="text-sm text-slate-400 mt-1">
            Target: {prediction.target} • Category: {prediction.category}
          </p>
        </div>
        <div className="text-right">
          <span className={`text-2xl font-bold px-3 py-1 rounded-lg ${probabilityColor}`}>
            {probability}%
          </span>
          <p className="text-xs text-slate-500 mt-1">Probability</p>
        </div>
      </div>

      <div className="flex items-center gap-2 mb-3 text-sm text-slate-400">
        <Clock className="w-4 h-4" />
        <span>{prediction.timeframe}</span>
      </div>

      {prediction.risk_factors && prediction.risk_factors.length > 0 && (
        <div className="mb-3">
          <p className="text-xs text-slate-500 mb-2">Risk Factors:</p>
          <div className="flex flex-wrap gap-1.5">
            {prediction.risk_factors.map((factor: string, j: number) => (
              <span
                key={j}
                className="text-xs bg-slate-700/50 px-2 py-1 rounded-lg text-slate-300 border border-slate-600/50"
              >
                {factor.length > 60 ? factor.substring(0, 60) + '...' : factor}
              </span>
            ))}
          </div>
        </div>
      )}

      {prediction.recommended_actions && prediction.recommended_actions.length > 0 && (
        <div>
          <p className="text-xs text-slate-500 mb-2">Recommended Actions:</p>
          <ul className="space-y-1.5">
            {prediction.recommended_actions.map((action: string, j: number) => (
              <li key={j} className="text-sm text-green-400 flex items-start gap-2">
                <span className="text-green-500">•</span>
                {action}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

// Empty State
function EmptyState({
  icon: Icon,
  title,
  description,
}: {
  icon: any;
  title: string;
  description: string;
}) {
  return (
    <div className="p-8 text-center">
      <div className="w-16 h-16 mx-auto mb-4 rounded-full bg-slate-800/50 flex items-center justify-center">
        <Icon className="w-8 h-8 text-slate-500" />
      </div>
      <p className="text-slate-400 font-medium">{title}</p>
      <p className="text-slate-500 text-sm mt-1">{description}</p>
    </div>
  );
}

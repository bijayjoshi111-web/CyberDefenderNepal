import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Shield,
  Search,
  Plus,
  RefreshCw,
  Globe,
  Hash,
  Link,
  Server,
} from 'lucide-react';
import {
  getThreatIntelStats,
  updateThreatFeeds,
  checkIndicator,
  addThreatIndicator,
} from '../services/api';

export default function ThreatIntelligence() {
  const queryClient = useQueryClient();
  const [searchType, setSearchType] = useState('ip');
  const [searchValue, setSearchValue] = useState('');
  const [searchResult, setSearchResult] = useState<any>(null);
  const [newIndicator, setNewIndicator] = useState({ type: 'ip', value: '', threatType: 'malicious' });

  const { data: stats } = useQuery({
    queryKey: ['threatIntelStats'],
    queryFn: getThreatIntelStats,
    refetchInterval: 60000,
  });

  const updateMutation = useMutation({
    mutationFn: updateThreatFeeds,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['threatIntelStats'] });
    },
  });

  const searchMutation = useMutation({
    mutationFn: ({ type, value }: { type: string; value: string }) =>
      checkIndicator(type, value),
    onSuccess: (data) => {
      setSearchResult(data);
    },
  });

  const addMutation = useMutation({
    mutationFn: () =>
      addThreatIndicator(newIndicator.value, newIndicator.type, newIndicator.threatType),
    onSuccess: () => {
      setNewIndicator({ type: 'ip', value: '', threatType: 'malicious' });
      queryClient.invalidateQueries({ queryKey: ['threatIntelStats'] });
    },
  });

  const handleSearch = () => {
    if (searchValue.trim()) {
      searchMutation.mutate({ type: searchType, value: searchValue });
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Intelligence</h1>
          <p className="text-slate-400 mt-1">
            Manage threat feeds, IOCs, and intelligence data
          </p>
        </div>
        <button
          onClick={() => updateMutation.mutate()}
          disabled={updateMutation.isPending}
          className="btn btn-primary flex items-center gap-2"
        >
          <RefreshCw className={`w-4 h-4 ${updateMutation.isPending ? 'animate-spin' : ''}`} />
          Update Feeds
        </button>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <StatCard
          icon={Server}
          label="Malicious IPs"
          value={stats?.total_ips || 0}
          color="red"
        />
        <StatCard
          icon={Globe}
          label="Malicious Domains"
          value={stats?.total_domains || 0}
          color="orange"
        />
        <StatCard
          icon={Hash}
          label="File Hashes"
          value={stats?.total_hashes || 0}
          color="purple"
        />
        <StatCard
          icon={Link}
          label="Malicious URLs"
          value={stats?.total_urls || 0}
          color="blue"
        />
      </div>

      {/* Search and Add */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* IOC Search */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Search IOC</h3>
          </div>
          <div className="card-body">
            <div className="flex gap-3 mb-4">
              <select
                value={searchType}
                onChange={(e) => setSearchType(e.target.value)}
                className="px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white"
              >
                <option value="ip">IP Address</option>
                <option value="domain">Domain</option>
                <option value="hash">File Hash</option>
                <option value="url">URL</option>
              </select>
              <input
                type="text"
                value={searchValue}
                onChange={(e) => setSearchValue(e.target.value)}
                placeholder="Enter indicator value..."
                className="flex-1 px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
              />
              <button
                onClick={handleSearch}
                disabled={searchMutation.isPending}
                className="btn btn-primary"
              >
                <Search className="w-4 h-4" />
              </button>
            </div>

            {searchResult && (
              <div
                className={`p-4 rounded-lg border ${
                  searchResult.is_malicious
                    ? 'bg-red-500/10 border-red-500/50'
                    : 'bg-green-500/10 border-green-500/50'
                }`}
              >
                <div className="flex items-center gap-3 mb-2">
                  {searchResult.is_malicious ? (
                    <Shield className="w-6 h-6 text-red-500" />
                  ) : (
                    <Shield className="w-6 h-6 text-green-500" />
                  )}
                  <span
                    className={`text-lg font-medium ${
                      searchResult.is_malicious ? 'text-red-400' : 'text-green-400'
                    }`}
                  >
                    {searchResult.is_malicious ? 'Malicious' : 'Not Found'}
                  </span>
                </div>
                <div className="text-sm text-slate-300">
                  <p>
                    <span className="text-slate-400">Indicator:</span> {searchResult.indicator}
                  </p>
                  <p>
                    <span className="text-slate-400">Type:</span> {searchResult.type}
                  </p>
                  {searchResult.confidence && (
                    <p>
                      <span className="text-slate-400">Confidence:</span>{' '}
                      {(searchResult.confidence * 100).toFixed(0)}%
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Add Custom IOC */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Add Custom IOC</h3>
          </div>
          <div className="card-body">
            <div className="space-y-4">
              <div>
                <label className="block text-sm text-slate-400 mb-2">Indicator Type</label>
                <select
                  value={newIndicator.type}
                  onChange={(e) => setNewIndicator({ ...newIndicator, type: e.target.value })}
                  className="w-full px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white"
                >
                  <option value="ip">IP Address</option>
                  <option value="domain">Domain</option>
                  <option value="hash">File Hash</option>
                  <option value="url">URL</option>
                </select>
              </div>
              <div>
                <label className="block text-sm text-slate-400 mb-2">Value</label>
                <input
                  type="text"
                  value={newIndicator.value}
                  onChange={(e) => setNewIndicator({ ...newIndicator, value: e.target.value })}
                  placeholder="Enter indicator value..."
                  className="w-full px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <label className="block text-sm text-slate-400 mb-2">Threat Type</label>
                <select
                  value={newIndicator.threatType}
                  onChange={(e) => setNewIndicator({ ...newIndicator, threatType: e.target.value })}
                  className="w-full px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white"
                >
                  <option value="malicious">Malicious</option>
                  <option value="phishing">Phishing</option>
                  <option value="c2">C2 Server</option>
                  <option value="botnet">Botnet</option>
                  <option value="ransomware">Ransomware</option>
                </select>
              </div>
              <button
                onClick={() => addMutation.mutate()}
                disabled={addMutation.isPending || !newIndicator.value.trim()}
                className="btn btn-primary w-full flex items-center justify-center gap-2"
              >
                <Plus className="w-4 h-4" />
                Add Indicator
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Threat Feeds */}
      <div className="card">
        <div className="card-header">
          <h3 className="text-lg font-semibold text-white">Threat Feeds</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Feed Name</th>
                <th>Status</th>
                <th>Indicators</th>
                <th>Last Update</th>
              </tr>
            </thead>
            <tbody>
              {stats?.feeds?.map((feed: any, i: number) => (
                <tr key={i}>
                  <td className="text-white">{feed.name}</td>
                  <td>
                    <span
                      className={`badge ${feed.enabled ? 'badge-low' : 'badge-medium'}`}
                    >
                      {feed.enabled ? 'Active' : 'Disabled'}
                    </span>
                  </td>
                  <td className="text-slate-300">
                    {feed.indicator_count?.toLocaleString() || 0}
                  </td>
                  <td className="text-slate-400">
                    {feed.last_update
                      ? new Date(feed.last_update).toLocaleString()
                      : 'Never'}
                  </td>
                </tr>
              ))}
              {(!stats?.feeds || stats.feeds.length === 0) && (
                <tr>
                  <td colSpan={4} className="text-center text-slate-500 py-8">
                    No feeds configured
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function StatCard({
  icon: Icon,
  label,
  value,
  color,
}: {
  icon: any;
  label: string;
  value: number;
  color: string;
}) {
  const colorClasses = {
    red: 'bg-red-500/20 text-red-400',
    orange: 'bg-orange-500/20 text-orange-400',
    purple: 'bg-purple-500/20 text-purple-400',
    blue: 'bg-blue-500/20 text-blue-400',
  };

  return (
    <div className="stat-card">
      <div className="flex items-center gap-3 mb-3">
        <div className={`p-2 rounded-lg ${colorClasses[color as keyof typeof colorClasses]}`}>
          <Icon className="w-5 h-5" />
        </div>
        <span className="text-slate-400">{label}</span>
      </div>
      <div className="text-3xl font-bold text-white">{value.toLocaleString()}</div>
    </div>
  );
}

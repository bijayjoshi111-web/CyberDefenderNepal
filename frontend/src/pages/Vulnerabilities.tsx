import { useQuery } from '@tanstack/react-query';
import {
  Bug,
  RefreshCw,
  AlertTriangle,
  Shield,
  Package,
  Settings,
} from 'lucide-react';
import { runVulnerabilityScan } from '../services/api';

export default function Vulnerabilities() {
  const { data: scanResults, refetch, isFetching } = useQuery({
    queryKey: ['vulnerabilityScan'],
    queryFn: runVulnerabilityScan,
    enabled: false,
  });

  const handleScan = () => {
    refetch();
  };

  const criticalVulns = scanResults?.vulnerabilities?.filter((v: any) => v.severity === 'critical') || [];
  const highVulns = scanResults?.vulnerabilities?.filter((v: any) => v.severity === 'high') || [];
  const mediumVulns = scanResults?.vulnerabilities?.filter((v: any) => v.severity === 'medium') || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerability Management</h1>
          <p className="text-slate-400 mt-1">
            Scan for vulnerabilities and manage patches
          </p>
        </div>
        <button
          onClick={handleScan}
          disabled={isFetching}
          className="btn btn-primary flex items-center gap-2"
        >
          <RefreshCw className={`w-4 h-4 ${isFetching ? 'animate-spin' : ''}`} />
          {isFetching ? 'Scanning...' : 'Run Scan'}
        </button>
      </div>

      {/* Stats */}
      {scanResults && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <div className="stat-card">
            <div className="flex items-center gap-3 mb-2">
              <Bug className="w-5 h-5 text-red-400" />
              <span className="text-slate-400">Critical</span>
            </div>
            <div className="text-3xl font-bold text-red-400">{criticalVulns.length}</div>
          </div>
          <div className="stat-card">
            <div className="flex items-center gap-3 mb-2">
              <AlertTriangle className="w-5 h-5 text-orange-400" />
              <span className="text-slate-400">High</span>
            </div>
            <div className="text-3xl font-bold text-orange-400">{highVulns.length}</div>
          </div>
          <div className="stat-card">
            <div className="flex items-center gap-3 mb-2">
              <Shield className="w-5 h-5 text-yellow-400" />
              <span className="text-slate-400">Medium</span>
            </div>
            <div className="text-3xl font-bold text-yellow-400">{mediumVulns.length}</div>
          </div>
          <div className="stat-card">
            <div className="flex items-center gap-3 mb-2">
              <Package className="w-5 h-5 text-blue-400" />
              <span className="text-slate-400">Software</span>
            </div>
            <div className="text-3xl font-bold text-white">
              {scanResults.software_inventory?.length || 0}
            </div>
          </div>
        </div>
      )}

      {/* Risk Score */}
      {scanResults && (
        <div className="card">
          <div className="card-body">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-lg font-semibold text-white mb-1">Overall Risk Score</h3>
                <p className="text-sm text-slate-400">
                  Based on detected vulnerabilities and configurations
                </p>
              </div>
              <div className="text-right">
                <div
                  className={`text-4xl font-bold ${
                    scanResults.risk_score > 0.7
                      ? 'text-red-400'
                      : scanResults.risk_score > 0.4
                      ? 'text-yellow-400'
                      : 'text-green-400'
                  }`}
                >
                  {(scanResults.risk_score * 100).toFixed(0)}%
                </div>
                <p className="text-sm text-slate-400">
                  {scanResults.risk_score > 0.7
                    ? 'High Risk'
                    : scanResults.risk_score > 0.4
                    ? 'Medium Risk'
                    : 'Low Risk'}
                </p>
              </div>
            </div>
            <div className="mt-4 w-full bg-slate-700 rounded-full h-3">
              <div
                className={`h-3 rounded-full transition-all ${
                  scanResults.risk_score > 0.7
                    ? 'bg-red-500'
                    : scanResults.risk_score > 0.4
                    ? 'bg-yellow-500'
                    : 'bg-green-500'
                }`}
                style={{ width: `${scanResults.risk_score * 100}%` }}
              />
            </div>
          </div>
        </div>
      )}

      {/* Vulnerabilities Table */}
      {scanResults?.vulnerabilities?.length > 0 && (
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Detected Vulnerabilities</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>CVE ID</th>
                  <th>Title</th>
                  <th>Component</th>
                  <th>Severity</th>
                  <th>CVSS</th>
                  <th>Patch</th>
                </tr>
              </thead>
              <tbody>
                {scanResults.vulnerabilities.map((vuln: any, i: number) => (
                  <tr key={i}>
                    <td>
                      {vuln.cve_id ? (
                        <a
                          href={vuln.patch_url || `https://nvd.nist.gov/vuln/detail/${vuln.cve_id}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-blue-400 hover:underline"
                        >
                          {vuln.cve_id}
                        </a>
                      ) : (
                        <span className="text-slate-400">N/A</span>
                      )}
                    </td>
                    <td className="text-white max-w-xs truncate">{vuln.title}</td>
                    <td className="text-slate-300">{vuln.affected_component}</td>
                    <td>
                      <span className={`badge badge-${vuln.severity}`}>{vuln.severity}</span>
                    </td>
                    <td className="text-slate-400">
                      {vuln.cvss_score?.toFixed(1) || 'N/A'}
                    </td>
                    <td>
                      {vuln.patch_available ? (
                        <span className="badge badge-low">Available</span>
                      ) : (
                        <span className="badge badge-medium">Pending</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Configuration Issues */}
      {scanResults?.configuration_issues?.length > 0 && (
        <div className="card">
          <div className="card-header flex items-center gap-2">
            <Settings className="w-5 h-5 text-purple-400" />
            <h3 className="text-lg font-semibold text-white">Configuration Issues</h3>
          </div>
          <div className="card-body p-0">
            {scanResults.configuration_issues.map((issue: any, i: number) => (
              <div key={i} className="p-4 border-b border-slate-700 last:border-0">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-white font-medium">{issue.title}</span>
                  <span className={`badge badge-${issue.severity}`}>{issue.severity}</span>
                </div>
                <p className="text-sm text-slate-400 mb-2">{issue.category}</p>
                <div className="bg-slate-900 p-3 rounded-lg">
                  <p className="text-sm text-green-400">
                    <strong>Remediation:</strong> {issue.remediation}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Patch Recommendations */}
      {scanResults?.patch_recommendations?.length > 0 && (
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Patch Recommendations</h3>
          </div>
          <div className="card-body p-0">
            {scanResults.patch_recommendations.map((rec: any, i: number) => (
              <div key={i} className="p-4 border-b border-slate-700 last:border-0">
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-3">
                    <span
                      className={`badge ${
                        rec.priority === 'immediate'
                          ? 'badge-critical'
                          : rec.priority === 'high'
                          ? 'badge-high'
                          : 'badge-medium'
                      }`}
                    >
                      {rec.priority}
                    </span>
                    <span className="text-white">{rec.component}</span>
                  </div>
                  <span className="text-sm text-slate-400">{rec.vulnerability}</span>
                </div>
                <p className="text-sm text-slate-300">{rec.action}</p>
                {rec.patch_url && (
                  <a
                    href={rec.patch_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-sm text-blue-400 hover:underline mt-2 inline-block"
                  >
                    View Patch Details →
                  </a>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* No Scan Results */}
      {!scanResults && !isFetching && (
        <div className="card">
          <div className="card-body text-center py-16">
            <Bug className="w-16 h-16 mx-auto text-slate-600 mb-4" />
            <h3 className="text-lg font-medium text-white mb-2">No Scan Results</h3>
            <p className="text-slate-400 mb-6">
              Click "Run Scan" to check for vulnerabilities
            </p>
            <button onClick={handleScan} className="btn btn-primary">
              Start Vulnerability Scan
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import {
  Mail,
  AlertTriangle,
  Link,
  Paperclip,
  CheckCircle,
  XCircle,
  Search,
} from 'lucide-react';
import { analyzeEmail } from '../services/api';

export default function EmailSecurity() {
  const [emailContent, setEmailContent] = useState('');
  const [analysisResult, setAnalysisResult] = useState<any>(null);

  const analyzeMutation = useMutation({
    mutationFn: analyzeEmail,
    onSuccess: (data) => {
      setAnalysisResult(data);
    },
  });

  const handleAnalyze = () => {
    if (emailContent.trim()) {
      analyzeMutation.mutate(emailContent);
    }
  };

  const sampleEmail = `From: security@g00gle-support.com
To: user@company.com
Subject: Urgent: Your account has been compromised!
Date: Mon, 11 Dec 2024 10:30:00 +0000
Message-ID: <123456@fake.com>

Dear User,

We have detected unusual activity on your account. Your account will be suspended within 24 hours unless you verify your identity immediately.

Click here to verify: http://192.168.1.100/verify?user=victim

Please act now to avoid losing access to your account.

Best regards,
Google Security Team`;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Email Security</h1>
          <p className="text-slate-400 mt-1">
            Analyze emails for phishing, malware, and other threats
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Email Input */}
        <div className="card">
          <div className="card-header flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white">Email Analysis</h3>
            <button
              onClick={() => setEmailContent(sampleEmail)}
              className="text-sm text-blue-400 hover:text-blue-300"
            >
              Load Sample
            </button>
          </div>
          <div className="card-body">
            <textarea
              value={emailContent}
              onChange={(e) => setEmailContent(e.target.value)}
              placeholder="Paste raw email content here (including headers)..."
              className="w-full h-64 bg-slate-900 border border-slate-700 rounded-lg p-4 text-sm text-slate-100 font-mono focus:outline-none focus:border-blue-500"
            />
            <button
              onClick={handleAnalyze}
              disabled={analyzeMutation.isPending || !emailContent.trim()}
              className="btn btn-primary w-full mt-4 flex items-center justify-center gap-2"
            >
              <Search className="w-4 h-4" />
              {analyzeMutation.isPending ? 'Analyzing...' : 'Analyze Email'}
            </button>
          </div>
        </div>

        {/* Analysis Result */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Analysis Result</h3>
          </div>
          <div className="card-body">
            {analysisResult ? (
              <div className="space-y-6">
                {/* Threat Score */}
                <div className="flex items-center justify-between p-4 bg-slate-900 rounded-lg">
                  <div>
                    <p className="text-sm text-slate-400">Threat Score</p>
                    <p className="text-3xl font-bold text-white">
                      {(analysisResult.threat_score * 100).toFixed(0)}%
                    </p>
                  </div>
                  <div
                    className={`w-16 h-16 rounded-full flex items-center justify-center ${
                      analysisResult.threat_score > 0.7
                        ? 'bg-red-500/20 text-red-400'
                        : analysisResult.threat_score > 0.4
                        ? 'bg-yellow-500/20 text-yellow-400'
                        : 'bg-green-500/20 text-green-400'
                    }`}
                  >
                    {analysisResult.is_phishing ? (
                      <AlertTriangle className="w-8 h-8" />
                    ) : (
                      <CheckCircle className="w-8 h-8" />
                    )}
                  </div>
                </div>

                {/* Verdict */}
                <div>
                  <p className="text-sm text-slate-400 mb-2">Verdict</p>
                  <div className="flex flex-wrap gap-2">
                    {analysisResult.is_phishing && (
                      <span className="badge badge-critical">Phishing</span>
                    )}
                    {analysisResult.has_malware && (
                      <span className="badge badge-critical">Malware</span>
                    )}
                    {!analysisResult.is_phishing && !analysisResult.has_malware && (
                      <span className="badge badge-low">Clean</span>
                    )}
                  </div>
                </div>

                {/* Email Details */}
                <div className="space-y-2">
                  <div className="flex justify-between text-sm">
                    <span className="text-slate-400">Sender</span>
                    <span className="text-white">{analysisResult.sender}</span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-slate-400">Subject</span>
                    <span className="text-white truncate max-w-48">
                      {analysisResult.subject}
                    </span>
                  </div>
                </div>

                {/* Authentication */}
                <div>
                  <p className="text-sm text-slate-400 mb-2">Authentication</p>
                  <div className="grid grid-cols-3 gap-2">
                    <AuthBadge label="SPF" status={analysisResult.authentication?.spf} />
                    <AuthBadge label="DKIM" status={analysisResult.authentication?.dkim} />
                    <AuthBadge label="DMARC" status={analysisResult.authentication?.dmarc} />
                  </div>
                </div>

                {/* Recommendation */}
                <div className="p-4 bg-slate-900 rounded-lg border border-slate-700">
                  <p className="text-sm text-slate-400 mb-1">Recommendation</p>
                  <p className="text-white">{analysisResult.recommendation}</p>
                </div>
              </div>
            ) : (
              <div className="h-64 flex items-center justify-center text-slate-500">
                <div className="text-center">
                  <Mail className="w-12 h-12 mx-auto mb-3 opacity-50" />
                  <p>Paste an email to analyze</p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Detailed Findings */}
      {analysisResult && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Threat Indicators */}
          <div className="card">
            <div className="card-header">
              <h3 className="text-lg font-semibold text-white">Threat Indicators</h3>
            </div>
            <div className="card-body p-0 max-h-80 overflow-y-auto">
              {analysisResult.threat_indicators?.length > 0 ? (
                analysisResult.threat_indicators.map((indicator: any, i: number) => (
                  <div key={i} className="p-4 border-b border-slate-700">
                    <div className="flex items-center gap-2 mb-1">
                      <span className={`badge badge-${indicator.severity}`}>
                        {indicator.severity}
                      </span>
                      <span className="text-white text-sm">{indicator.type}</span>
                    </div>
                    <p className="text-xs text-slate-400">{indicator.description}</p>
                  </div>
                ))
              ) : (
                <div className="p-8 text-center text-slate-500">
                  No threat indicators found
                </div>
              )}
            </div>
          </div>

          {/* Suspicious URLs */}
          <div className="card">
            <div className="card-header flex items-center gap-2">
              <Link className="w-5 h-5 text-blue-400" />
              <h3 className="text-lg font-semibold text-white">Suspicious URLs</h3>
            </div>
            <div className="card-body p-0 max-h-80 overflow-y-auto">
              {analysisResult.suspicious_urls?.length > 0 ? (
                analysisResult.suspicious_urls.map((url: any, i: number) => (
                  <div key={i} className="p-4 border-b border-slate-700">
                    <p className="text-white text-sm font-mono truncate mb-2">
                      {url.url}
                    </p>
                    <div className="flex flex-wrap gap-1">
                      {url.reasons?.map((reason: string, j: number) => (
                        <span key={j} className="text-xs bg-red-500/20 text-red-400 px-2 py-1 rounded">
                          {reason}
                        </span>
                      ))}
                    </div>
                  </div>
                ))
              ) : (
                <div className="p-8 text-center text-slate-500">
                  No suspicious URLs found
                </div>
              )}
            </div>
          </div>

          {/* Attachments */}
          <div className="card lg:col-span-2">
            <div className="card-header flex items-center gap-2">
              <Paperclip className="w-5 h-5 text-purple-400" />
              <h3 className="text-lg font-semibold text-white">Attachments</h3>
            </div>
            <div className="card-body">
              {analysisResult.attachments?.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Filename</th>
                        <th>Type</th>
                        <th>Size</th>
                        <th>Hash (SHA256)</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {analysisResult.attachments.map((attachment: any, i: number) => (
                        <tr key={i}>
                          <td className="text-white">{attachment.filename}</td>
                          <td className="text-slate-400">{attachment.content_type}</td>
                          <td className="text-slate-400">
                            {(attachment.size / 1024).toFixed(1)} KB
                          </td>
                          <td className="text-slate-400 font-mono text-xs">
                            {attachment.hash?.substring(0, 16)}...
                          </td>
                          <td>
                            {attachment.is_suspicious ? (
                              <span className="badge badge-critical">Suspicious</span>
                            ) : (
                              <span className="badge badge-low">Clean</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="text-center text-slate-500 py-8">
                  No attachments found
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function AuthBadge({ label, status }: { label: string; status: boolean | null }) {
  return (
    <div
      className={`p-2 rounded-lg text-center ${
        status === true
          ? 'bg-green-500/20 text-green-400'
          : status === false
          ? 'bg-red-500/20 text-red-400'
          : 'bg-slate-700 text-slate-400'
      }`}
    >
      <div className="flex items-center justify-center gap-1">
        {status === true ? (
          <CheckCircle className="w-4 h-4" />
        ) : status === false ? (
          <XCircle className="w-4 h-4" />
        ) : null}
        <span className="text-sm font-medium">{label}</span>
      </div>
      <p className="text-xs mt-1">
        {status === true ? 'Pass' : status === false ? 'Fail' : 'N/A'}
      </p>
    </div>
  );
}

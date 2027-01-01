import { useEffect, useState } from 'react';
import './App.css';

const API_URL = 'http://127.0.0.1:8000';

type CommitInfo = {
  repo: string;
  sha: string;
};

type Alert = {
  id: number;
  alert_id: string;
  rule_id: string;
  file: string;
  start_line: number;
  end_line: number;
  severity: string;
  message: string;
  language: string;
  cwe: string[] | string | null;
  label: string;
  confidence: number;
  feedback: string | null;
};

type AnalysisResult = {
  analysis_id: number | null;
  repo: string;
  sha: string;
  message: string;
  risk_level: string;
  model_version: string | null;
  threshold: number | null;
  alerts: Alert[];
  semgrep_errors: number;
  timings: {
    github_s?: number;
    semgrep_s?: number;
    model_s?: number;
  };
  files: Array<{
    file: string;
    status: string;
    added_lines: number[];
    has_patch: boolean;
  }>;
  created_at?: string;
};

function App() {
  const [commit, setCommit] = useState<CommitInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);

  useEffect(() => {
    async function detectCommit() {
      try {
        const tabs = await browser.tabs.query({
          active: true,
          currentWindow: true,
        });

        const activeTab = tabs[0];

        if (!activeTab?.url) {
          setError('Cannot detect the current tab.');
          return;
        }

        const url = new URL(activeTab.url);

        if (url.hostname !== 'github.com') {
          setError('Please open a GitHub commit page.');
          return;
        }

        const match = url.pathname.match(
          /^\/([^/]+)\/([^/]+)\/commit\/([a-f0-9]{7,40})(?:\/|$)/i
        );

        if (!match) {
          setError('This page is not a GitHub commit.');
          return;
        }

        const owner = match[1];
        const repository = match[2];
        const sha = match[3];
        
        if (!owner || !repository || !sha) {
          setError('Could not read commit information.');
          return;
        }
        
        setCommit({
          repo: `${owner}/${repository}`,
          sha,
        });
      } catch (err) {
        console.error('Commit Guard error:', err);
        setError('Could not detect the current commit.');
      } finally {
        setLoading(false);
      }
    }

    detectCommit();
  }, []);

  async function analyzeCommit() {
    if (!commit || analyzing) return;

    setAnalyzing(true);
    setError('');
    setAnalysis(null);

    try {
      const response = await fetch(`${API_URL}/analyze`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          repo: commit.repo,
          sha: commit.sha,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || `Analysis failed with status ${response.status}`
        );
      }

      setAnalysis(data as AnalysisResult);
    } catch (err) {
      console.error('Commit analysis error:', err);

      if (err instanceof Error) {
        setError(err.message);
      } else {
        setError('Could not connect to Commit Guard API.');
      }
    } finally {
      setAnalyzing(false);
    }
  }

  return (
    <main className="popup">
      <h1>Commit Guard</h1>
      <p className="subtitle">Intelligent commit security analysis</p>

      {loading && <p>Checking current page...</p>}

      {!loading && error && !commit && (
        <div className="status-message">
          {error}
        </div>
      )}

      {!loading && commit && (
        <section className="commit-info">
          <div className="status-success">
            GitHub commit detected
          </div>

          <div className="info-item">
            <span className="info-label">Repository</span>
            <strong>{commit.repo}</strong>
          </div>

          <div className="info-item">
            <span className="info-label">Commit SHA</span>
            <strong>{commit.sha}</strong>
          </div>

          <button onClick={analyzeCommit} disabled={analyzing}>
            {analyzing ? 'Analyzing...' : 'Analyze this commit'}
          </button>

          {analyzing && (
            <p className="coming-soon">
              Scanning commit with Semgrep and ML model. Please wait...
            </p>
          )}

          {error && (
            <div className="status-message">
              {error}
            </div>
          )}

          {analysis && (
            <section className="analysis-result">
              <h2>Analysis Result</h2>

              <div className="info-item">
                <span className="info-label">Risk Level</span>
                <strong>{analysis.risk_level}</strong>
              </div>

              <div className="info-item">
                <span className="info-label">Total Alerts</span>
                <strong>{analysis.alerts.length}</strong>
              </div>

              <div className="info-item">
                <span className="info-label">Semgrep Errors</span>
                <strong>{analysis.semgrep_errors}</strong>
              </div>

              <div className="info-item">
                <span className="info-label">Analysis ID</span>
                <strong>{analysis.analysis_id ?? 'Not saved'}</strong>
              </div>

              <h3>Security Alerts</h3>

              {analysis.alerts.length === 0 ? (
                <p>No security alerts found.</p>
              ) : (
                analysis.alerts.map((alert) => (
                  <article className="alert-card" key={alert.id}>
                    <strong>{alert.rule_id}</strong>
                    <p>{alert.message}</p>

                    <div className="info-item">
                      <span className="info-label">File</span>
                      <strong>{alert.file}:{alert.start_line}</strong>
                    </div>

                    <div className="info-item">
                      <span className="info-label">Severity</span>
                      <strong>{alert.severity}</strong>
                    </div>

                    <div className="info-item">
                      <span className="info-label">ML Label</span>
                      <strong>{alert.label}</strong>
                    </div>

                    <div className="info-item">
                      <span className="info-label">Confidence</span>
                      <strong>
                        {(alert.confidence * 100).toFixed(1)}%
                      </strong>
                    </div>
                  </article>
                ))
              )}
            </section>
          )}
        </section>
      )}
    </main>
  );
}

export default App;
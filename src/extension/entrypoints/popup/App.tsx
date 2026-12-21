
import { useEffect, useState } from 'react';
import './App.css';

type CommitInfo = {
  repo: string;
  sha: string;
};

function App() {
  const [commit, setCommit] = useState<CommitInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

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

        const [, owner, repository, sha] = match;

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

  return (
    <main className="popup">
      <h1>Commit Guard</h1>
      <p className="subtitle">Intelligent commit security analysis</p>

      {loading && <p>Checking current page...</p>}

      {!loading && error && (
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

          <button disabled>
            Analyze this commit
          </button>

          <p className="coming-soon">
            Analysis will be connected in the next stage.
          </p>
        </section>
      )}
    </main>
  );
}

export default App;

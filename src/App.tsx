import { useEffect, useRef, useState } from 'react';
import './App.css';
import { analyzeUrl } from './utils/urlAnalyzer';
import type { AnalysisResult, HistoryEntry, RiskLevel } from './types/url';
import { ScoreBadge } from './components/ScoreBadge';
import { UrlBreakdown } from './components/UrlBreakdown';
import { FindingsList } from './components/FindingsList';

const STORAGE_KEY = 'url-risk-history-v1';
const MAX_HISTORY = 10;

const SAMPLES: { label: string; url: string; tone: RiskLevel }[] = [
  { label: 'Safe example', url: 'https://www.wikipedia.org/wiki/Phishing', tone: 'safe' },
  { label: 'Suspicious example', url: 'https://secure-login.example-support.com/verify-account', tone: 'suspicious' },
  { label: 'High-risk example', url: 'http://admin:pass@192.168.0.1.xn--paypa1-6ve.com/login/verify?redirect=https://bit.ly/3fake', tone: 'high-risk' },
];

function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (e): e is HistoryEntry =>
        e && typeof e === 'object' && typeof (e as HistoryEntry).id === 'string' && typeof (e as HistoryEntry).input === 'string',
    );
  } catch {
    return [];
  }
}

function saveHistory(entries: HistoryEntry[]): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
}

function makeId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function levelLabel(level: RiskLevel): string {
  if (level === 'high-risk') return 'High risk';
  if (level === 'suspicious') return 'Suspicious';
  if (level === 'invalid') return 'Invalid';
  return 'Safe';
}

export default function App() {
  const [input, setInput] = useState('');
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const [pulseKey, setPulseKey] = useState(0); // re-mount result card for a subtle transition
  const [notice, setNotice] = useState<string | null>(null);
  const noticeTimer = useRef<number | null>(null);

  const flash = (msg: string) => {
    setNotice(msg);
    if (noticeTimer.current) window.clearTimeout(noticeTimer.current);
    noticeTimer.current = window.setTimeout(() => setNotice(null), 1600);
  };

  useEffect(() => {
    saveHistory(history);
  }, [history]);

  const runCheck = (value: string, source: 'manual' | 'sample' | 'history' = 'manual') => {
    const trimmed = value.trim();
    if (!trimmed) {
      setResult(null);
      setNotice(null);
      return;
    }
    const analysis = analyzeUrl(trimmed);
    setResult(analysis);
    setPulseKey((k) => k + 1);
    if (source === 'history') flash('Re-checked from history.');
    if (analysis.valid) {
      const entry: HistoryEntry = {
        id: makeId(),
        input: analysis.input,
        normalizedUrl: analysis.normalizedUrl,
        score: analysis.score,
        level: analysis.level,
        checkedAt: new Date().toISOString(),
      };
      setHistory((prev) => [entry, ...prev.filter((h) => h.input !== entry.input)].slice(0, MAX_HISTORY));
    }
  };

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runCheck(input);
  };

  const onSample = (url: string) => {
    setInput(url);
    runCheck(url, 'sample');
  };

  const onRecheck = (entry: HistoryEntry) => {
    setInput(entry.input);
    runCheck(entry.input, 'history');
  };

  const clearHistory = () => {
    setHistory([]);
    flash('History cleared.');
  };

  const clearResult = () => {
    setInput('');
    setResult(null);
    flash('Result cleared.');
  };

  const copyAnalyzed = async () => {
    if (!result) return;
    const text = result.normalizedUrl || result.input;
    try {
      await navigator.clipboard.writeText(text);
      flash('Copied URL to clipboard.');
    } catch {
      // Fallback for non-secure contexts; keeps it dependency-free.
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      flash('Copied URL to clipboard.');
    }
  };

  return (
    <div className="app">
      <header className="app-header">
        <h1>URL Risk Analyzer</h1>
        <p className="tagline">Static, client-side checks for common link red flags. Nothing leaves your browser.</p>
      </header>

      <div className="disclaimer" role="note">
        <span className="disclaimer-icon" aria-hidden="true">&#9888;</span>
        <div>
          <strong>Static heuristic analysis only.</strong> This tool does not query live threat databases, does not visit the URL, and cannot guarantee a link is safe or malicious. Use it as a quick signal, not a verdict.
        </div>
      </div>

      <section className="panel">
        <h2>Check a URL</h2>
        <form className="input-row" onSubmit={onSubmit}>
          <label className="sr-only" htmlFor="url-input">URL to analyze</label>
          <input
            id="url-input"
            className="url-input"
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Paste a URL, e.g. https://example.com/login"
            autoComplete="off"
            spellCheck={false}
          />
          <button type="submit" className="btn-primary">Check URL</button>
          {input && (
            <button type="button" className="btn-secondary btn-inline" onClick={clearResult}>
              Clear
            </button>
          )}
        </form>

        <div className="samples">
          <span className="samples-label">Try a sample:</span>
          {SAMPLES.map((s) => (
            <button
              key={s.label}
              type="button"
              className={`sample-btn sample-${s.tone}`}
              onClick={() => onSample(s.url)}
              title={s.url}
            >
              {s.label}
            </button>
          ))}
        </div>
      </section>

      {result && (
        <div key={pulseKey} className="result-fade">
          <div className="results-grid">
            <section className="panel panel-result">
              <div className="result-header">
                <div className="result-header-left">
                  <h2>Risk assessment</h2>
                  <p className="analyzed-label">
                    Analyzed: <code>{result.input || '(empty)'}</code>
                  </p>
                  {result.normalizedUrl && result.normalizedUrl !== result.input && (
                    <p className="analyzed-label normalized-note">
                      Normalized: <code>{result.normalizedUrl}</code>
                    </p>
                  )}
                </div>
                <div className="result-header-right">
                  <ScoreBadge score={result.score} level={result.level} />
                  <button type="button" className="btn-secondary btn-copy" onClick={copyAnalyzed} title="Copy the analyzed URL">
                    Copy URL
                  </button>
                </div>
              </div>

              <div className="meter-wrap" aria-label={result.level === 'invalid' ? 'No risk score for invalid URL' : `Risk score ${result.score} out of 100`}>
                <div className="meter-track">
                  <div
                    className={`meter-fill ${result.level}`}
                    style={{ width: `${result.level === 'invalid' ? 0 : result.score}%` }}
                  />
                </div>
                <div className="meter-labels">
                  <span>0</span><span>Safe</span><span>Suspicious</span><span>High risk</span><span>100</span>
                </div>
              </div>
            </section>

            {result.parsed ? (
              <UrlBreakdown parsed={result.parsed} />
            ) : (
              <section className="panel">
                <h2>Parsed URL breakdown</h2>
                <p className="muted">No parsed URL available (invalid input).</p>
              </section>
            )}
          </div>

          <section className="panel">
            <h2>Triggered rules</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              Each finding adds points to the risk score. The score is capped at 100.
            </p>
            <FindingsList findings={result.findings} />
          </section>
        </div>
      )}

      <section className="panel">
        <div className="panel-header-row">
          <h2>Recent checks</h2>
          {history.length > 0 && (
            <button type="button" className="btn-secondary" onClick={clearHistory}>
              Clear history
            </button>
          )}
        </div>
        {history.length === 0 ? (
          <p className="muted">No checks yet. Results you analyze will appear here (stored locally in your browser).</p>
        ) : (
          <ul className="history-list">
            {history.map((h) => (
              <li key={h.id} className="history-item">
                <span className={`history-badge ${h.level}`}>{levelLabel(h.level)}</span>
                <span className="history-score">{h.score}/100</span>
                <span className="history-url" title={h.input}>{h.input}</span>
                <span className="history-time">{formatTime(h.checkedAt)}</span>
                <button type="button" className="history-action" onClick={() => onRecheck(h)}>
                  Re-check
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <footer className="footer">
        <p>
          Built with React + TypeScript. Analysis runs entirely in your browser using <code>new URL()</code> and static heuristics.
          <span className="muted"> Never auto-opens links; dangerous URLs are shown as plain text only.</span>
        </p>
      </footer>

      {notice && <div className="notice-toast" role="status" aria-live="polite">{notice}</div>}
    </div>
  );
}

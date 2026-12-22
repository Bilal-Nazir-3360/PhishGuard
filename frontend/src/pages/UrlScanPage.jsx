import { useState } from 'react';
import { api } from '../lib/api.js';
import RiskBadge from '../components/RiskBadge.jsx';
import ConfidenceGauge from '../components/ConfidenceGauge.jsx';
import HighlightedUrl from '../components/HighlightedUrl.jsx';
import AnalysisPanel from '../components/AnalysisPanel.jsx';

export default function UrlScanPage() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const scan = async (e) => {
    e?.preventDefault();
    if (!url.trim()) return;
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const data = await api.scanUrl(url.trim());
      setResult(data.prediction);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const loadExample = (u) => {
    setUrl(u);
    setResult(null);
    setError('');
  };

  const details = result?.details || {};

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">URL Phishing Scanner</h1>
        <p className="text-slate-600 mt-1">
          Paste any URL below. PhishGuard analyzes the structure, tokens, and domain
          characteristics to predict whether it’s phishing, suspicious, or safe.
        </p>
      </div>

      <form onSubmit={scan} className="card p-5 space-y-3">
        <label className="label" htmlFor="url-input">URL</label>
        <div className="flex flex-col sm:flex-row gap-2">
          <input
            id="url-input"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/login"
            className="input flex-1"
          />
          <button className="btn-primary" disabled={loading || !url.trim()}>
            {loading ? 'Scanning…' : 'Scan URL'}
          </button>
        </div>

        <div className="flex flex-wrap gap-2 pt-2">
          <span className="text-xs text-slate-500 self-center">Try:</span>
          {[
            'http://secure-paypal.com.verify-login.ru/account/update',
            'https://github.com/scikit-learn/scikit-learn',
            'http://bit.ly/free-gift-iphone',
          ].map((ex) => (
            <button
              type="button"
              key={ex}
              onClick={() => loadExample(ex)}
              className="chip bg-slate-100 text-slate-700 hover:bg-slate-200 max-w-full truncate"
            >
              {ex}
            </button>
          ))}
        </div>

        {error && (
          <div className="rounded-lg bg-rose-50 text-rose-700 ring-1 ring-rose-200 px-3 py-2 text-sm">
            {error}
          </div>
        )}
      </form>

      {result && (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="card p-6 lg:col-span-1 space-y-4">
              <div className="flex items-center justify-between">
                <RiskBadge label={result.label} size="lg" />
                <span className="text-xs text-slate-500">URL scan</span>
              </div>
              <ConfidenceGauge
                label={result.label}
                confidence={result.confidence}
                probabilityPhishing={result.probability_phishing}
              />
              <div className="rounded-lg bg-slate-50 ring-1 ring-slate-200 p-3 text-sm text-slate-700">
                <div className="label mb-1">Recommendation</div>
                {details.recommendation}
              </div>
            </div>

            <div className="card p-6 lg:col-span-2 space-y-5">
              <div>
                <div className="label mb-2">Scanned URL</div>
                <div className="p-3 rounded-lg bg-slate-50 ring-1 ring-slate-200 break-all">
                  <HighlightedUrl url={details.url} tokens={details.suspicious_tokens || []} />
                </div>
              </div>

              <div>
                <div className="label mb-2">Suspicious tokens in URL</div>
                {details.suspicious_tokens?.length ? (
                  <div className="flex flex-wrap gap-1.5">
                    {details.suspicious_tokens.map((t) => (
                      <span key={t} className="chip bg-rose-100 text-rose-800 ring-1 ring-rose-200">
                        {t}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-sm text-slate-500">No suspicious tokens detected.</p>
                )}
              </div>

              <div>
                <div className="label mb-2">Top contributing features</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {(details.top_features || []).map((f) => (
                    <div
                      key={f.feature}
                      className="flex items-center justify-between rounded-lg bg-slate-50 ring-1 ring-slate-200 px-3 py-2 text-sm"
                    >
                      <div>
                        <div className="font-medium text-slate-700">{f.feature}</div>
                        <div className="text-xs text-slate-500">value: {Number(f.value).toFixed(2)}</div>
                      </div>
                      <div className="text-xs text-slate-500">
                        w={Number(f.importance).toFixed(3)}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
          <AnalysisPanel details={details} />
        </>
      )}
    </div>
  );
}

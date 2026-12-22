import { useState } from 'react';
import { api } from '../lib/api.js';
import RiskBadge from '../components/RiskBadge.jsx';
import ConfidenceGauge from '../components/ConfidenceGauge.jsx';
import HighlightedText from '../components/HighlightedText.jsx';
import AnalysisPanel from '../components/AnalysisPanel.jsx';

const EXAMPLES = [
  {
    label: 'Phishing example',
    subject: 'URGENT: Your Apple ID has been locked',
    text:
      'Dear Customer, we detected unusual activity on your Apple ID. Your account has been temporarily suspended.\n\n' +
      'Click here to verify your identity and restore access. Failure to confirm within 24 hours will result in permanent account closure. ' +
      'Please update your password and confirm your billing information immediately.',
  },
  {
    label: 'Legitimate example',
    subject: 'Sprint retrospective notes',
    text:
      'Hi team, attached is the sprint retrospective summary. Key action items are listed at the bottom. ' +
      'Please review before Monday’s planning meeting and add your comments in the shared doc.',
  },
];

export default function EmailScanPage() {
  const [subject, setSubject] = useState('');
  const [text, setText] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const scan = async (e) => {
    e?.preventDefault();
    if (!text.trim()) return;
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const data = await api.scanEmail(text, subject || undefined);
      setResult(data.prediction);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const loadExample = (ex) => {
    setSubject(ex.subject);
    setText(ex.text);
    setResult(null);
    setError('');
  };

  const details = result?.details || {};
  const displayText = details.cleaned_text || text;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Email Phishing Scanner</h1>
        <p className="text-slate-600 mt-1">
          Paste an email (plain text or HTML). PhishGuard highlights suspicious phrases
          and predicts whether the message is phishing.
        </p>
      </div>

      <form onSubmit={scan} className="card p-5 space-y-3">
        <div>
          <label className="label" htmlFor="subj">Subject (optional)</label>
          <input
            id="subj"
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder="Subject line"
            className="input mt-1"
          />
        </div>
        <div>
          <label className="label" htmlFor="body">Email body</label>
          <textarea
            id="body"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Paste the full email content here..."
            className="input mt-1 min-h-[220px] font-mono text-[13px] leading-relaxed"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary" disabled={loading || !text.trim()}>
            {loading ? 'Analyzing…' : 'Scan Email'}
          </button>
          <span className="text-xs text-slate-500 ml-2">Try:</span>
          {EXAMPLES.map((ex) => (
            <button
              type="button"
              key={ex.label}
              onClick={() => loadExample(ex)}
              className="chip bg-slate-100 text-slate-700 hover:bg-slate-200"
            >
              {ex.label}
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
          {details.needs_review === true && (
            <div className="rounded-lg bg-amber-50 p-4 text-amber-950 ring-1 ring-amber-300">
              <h2 className="font-semibold">Needs review</h2>
              <p className="mt-1 text-sm">{details.review_reason}</p>
              <p className="mt-2 text-sm font-medium">
                Do not rely on the score below. Check this message manually or ask someone you trust.
              </p>
            </div>
          )}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="card p-6 lg:col-span-1 space-y-4">
              <div className="flex items-center justify-between">
                <RiskBadge label={result.label} size="lg" />
                <span className="text-xs text-slate-500">Email scan</span>
              </div>
              <ConfidenceGauge
                label={result.label}
                riskScore={details.risk_score}
                probabilityPhishing={result.probability_phishing}
                needsReview={details.needs_review === true}
              />
              <div className="rounded-lg bg-slate-50 ring-1 ring-slate-200 p-3 text-sm text-slate-700">
                <div className="label mb-1">Recommendation</div>
                {details.recommendation}
              </div>
            </div>

            <div className="card p-6 lg:col-span-2 space-y-5">
              <div>
                <div className="label mb-2">Email content (suspicious phrases highlighted)</div>
                <div className="p-4 rounded-lg bg-slate-50 ring-1 ring-slate-200 max-h-96 overflow-auto">
                  <HighlightedText text={displayText} spans={details.highlight_spans || []} />
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <div className="label mb-2">Suspicious phrases found</div>
                  {details.suspicious_phrases?.length ? (
                    <div className="flex flex-wrap gap-1.5">
                      {details.suspicious_phrases.map((p) => (
                        <span key={p} className="chip bg-rose-100 text-rose-800 ring-1 ring-rose-200">
                          {p}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-slate-500">No suspicious phrases matched.</p>
                  )}
                </div>
                <div>
                  <div className="label mb-2">Top phishing-weighted terms (model)</div>
                  {details.top_terms?.length ? (
                    <div className="space-y-1">
                      {details.top_terms.map((t) => (
                        <div key={t.term} className="flex items-center justify-between text-sm">
                          <span className="font-mono text-slate-700">{t.term}</span>
                          <span className="text-xs text-slate-500">+{t.weight}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-slate-500">No phishing-leaning terms dominated.</p>
                  )}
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

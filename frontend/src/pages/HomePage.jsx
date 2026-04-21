import { Link } from 'react-router-dom';
import { useEffect, useState } from 'react';
import { api } from '../lib/api.js';

function Stat({ label, value, tone = 'slate' }) {
  const tones = {
    slate: 'text-slate-700',
    rose: 'text-rose-600',
    amber: 'text-amber-600',
    emerald: 'text-emerald-600',
    brand: 'text-brand-600',
  };
  return (
    <div className="card p-5">
      <div className="label">{label}</div>
      <div className={`mt-2 text-3xl font-bold ${tones[tone]}`}>{value}</div>
    </div>
  );
}

export default function HomePage() {
  const [metrics, setMetrics] = useState(null);
  const [mlUp, setMlUp] = useState(null);

  useEffect(() => {
    api.mlHealth().then(() => setMlUp(true)).catch(() => setMlUp(false));
    api.mlMetrics().then(setMetrics).catch(() => {});
  }, []);

  return (
    <div className="space-y-10">
      <section className="relative overflow-hidden rounded-3xl bg-gradient-to-br from-brand-600 via-brand-700 to-indigo-800 text-white p-8 sm:p-12 shadow-card">
        <div className="absolute inset-0 opacity-30 bg-[radial-gradient(ellipse_at_top_right,_rgba(255,255,255,0.35),_transparent_50%)]" />
        <div className="relative max-w-3xl">
          <span className="chip bg-white/15 text-white ring-1 ring-white/20">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-300" />
            Real-time AI detection
          </span>
          <h1 className="mt-4 text-4xl sm:text-5xl font-extrabold leading-tight tracking-tight">
            Detect phishing URLs & emails with AI.
          </h1>
          <p className="mt-4 text-brand-50/90 text-lg max-w-2xl">
            PhishGuard combines machine learning and NLP to classify suspicious URLs and
            email content, highlight the risky phrases, and explain every decision with a
            confidence score.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <Link to="/url" className="btn bg-white text-brand-700 hover:bg-brand-50 font-semibold px-5 py-2.5">
              Scan a URL
            </Link>
            <Link to="/email" className="btn bg-white/10 text-white hover:bg-white/20 ring-1 ring-white/25 px-5 py-2.5">
              Scan an Email
            </Link>
          </div>
        </div>
      </section>

      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Stat
          label="ML service"
          value={mlUp === null ? '…' : mlUp ? 'Online' : 'Offline'}
          tone={mlUp ? 'emerald' : 'rose'}
        />
        <Stat
          label="URL model F1"
          value={metrics?.url ? `${(metrics.url.f1 * 100).toFixed(1)}%` : '—'}
          tone="brand"
        />
        <Stat
          label="Email model F1"
          value={metrics?.email ? `${(metrics.email.f1 * 100).toFixed(1)}%` : '—'}
          tone="brand"
        />
        <Stat
          label="Training samples"
          value={
            metrics?.url && metrics?.email
              ? (metrics.url.n_train + metrics.url.n_test) +
                (metrics.email.n_train + metrics.email.n_test)
              : '—'
          }
        />
      </section>

      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          {
            t: 'URL classifier',
            d: 'RandomForest trained on 24 lexical & structural URL features — length, dots, suspicious tokens, IP hosts, shorteners, entropy, HTTPS, subdomain depth.',
          },
          {
            t: 'Email NLP classifier',
            d: 'TF-IDF (1–2 grams) + Logistic Regression with class balancing. Highlights suspicious phrases like “verify”, “urgent”, “password”, “click here”.',
          },
          {
            t: 'Explainable results',
            d: 'Every prediction ships with a confidence score, top contributing features, and a recommended action for the user.',
          },
        ].map((f) => (
          <div key={f.t} className="card p-6">
            <div className="w-10 h-10 rounded-xl bg-brand-600/10 text-brand-700 grid place-items-center mb-3">
              <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <path d="M9 12l2 2 4-4" />
              </svg>
            </div>
            <h3 className="text-lg font-semibold">{f.t}</h3>
            <p className="mt-1 text-sm text-slate-600">{f.d}</p>
          </div>
        ))}
      </section>
    </div>
  );
}

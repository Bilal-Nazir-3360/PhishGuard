function formatPercent(value) {
  const number = getNumber(value);
  return Number.isFinite(number) ? `${number.toFixed(1)}%` : null;
}

function formatMlPercent(value) {
  const number = getNumber(value);
  if (!Number.isFinite(number)) return null;
  return number >= 99.95 ? 'over 99.9%' : `${number.toFixed(1)}%`;
}

function getNumber(value) {
  return typeof value === 'number'
    ? value
    : typeof value === 'string' && value.trim()
      ? Number(value)
      : NaN;
}

function badgeClass(status) {
  if (status === 'pass') return 'bg-emerald-100 text-emerald-800 ring-emerald-200';
  if (status === 'fail') return 'bg-rose-100 text-rose-800 ring-rose-200';
  return 'bg-slate-100 text-slate-600 ring-slate-200';
}

function normalizeAuthStatus(value) {
  if (value && typeof value === 'object') {
    value = value.status || value.result;
  }
  const status = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return ['pass', 'fail', 'none'].includes(status) ? status : 'unknown';
}

function severityClass(severity) {
  if (severity === 'high') return 'bg-rose-100 text-rose-800 ring-rose-200';
  if (severity === 'medium') return 'bg-amber-100 text-amber-800 ring-amber-200';
  return 'bg-slate-100 text-slate-600 ring-slate-200';
}

function riskClass(label) {
  if (label === 'phishing') return 'bg-rose-100 text-rose-800 ring-rose-200';
  if (label === 'suspicious') return 'bg-amber-100 text-amber-800 ring-amber-200';
  if (label === 'safe') return 'bg-emerald-100 text-emerald-800 ring-emerald-200';
  return 'bg-slate-100 text-slate-600 ring-slate-200';
}

export default function AnalysisPanel({ details }) {
  const data = details && typeof details === 'object' ? details : {};
  const reasons = Array.isArray(data.reasons)
    ? data.reasons.filter((reason) => typeof reason === 'string' && reason.trim())
    : typeof data.reasons === 'string' && data.reasons.trim()
      ? [data.reasons]
      : [];
  const auth = data.auth && typeof data.auth === 'object' && !Array.isArray(data.auth)
    ? data.auth
    : null;
  const hasAuth = auth && Object.values(auth).some((value) => value !== null && value !== undefined && value !== '');
  const links = Array.isArray(data.links)
    ? data.links.filter((link) => link && typeof link.display_url === 'string' && link.display_url.trim())
    : [];
  const rawRules = Array.isArray(data.rules) && data.rules.length ? data.rules : data.findings;
  const rules = Array.isArray(rawRules)
    ? rawRules.filter((rule) => rule && typeof rule.message === 'string' && rule.message.trim())
    : [];
  const ruleMessages = new Set(rules.map((rule) => rule.message.trim()));
  const notes = reasons.filter((reason) => !ruleMessages.has(reason.trim()));
  const mlProbability = formatMlPercent(data.ml_probability_phishing);
  const riskScore = formatPercent(data.risk_score);
  const hasScore = mlProbability !== null && riskScore !== null;

  if (!notes.length && !hasAuth && !links.length && !rules.length && data.reputable !== true && !hasScore) {
    return null;
  }

  return (
    <section className="card p-5 space-y-5">
      {notes.length > 0 && (
        <div>
          <h2 className="label mb-2">Notes</h2>
          <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700">
            {notes.map((note, index) => <li key={`${note}-${index}`}>{note}</li>)}
          </ul>
        </div>
      )}

      {hasAuth && (
        <div>
          <h2 className="label mb-2">Authentication</h2>
          <div className="flex flex-wrap gap-2">
            {['spf', 'dkim', 'dmarc'].map((method) => {
              const status = normalizeAuthStatus(auth[method] ?? auth[method.toUpperCase()]);
              return (
                <span
                  key={method}
                  className={`chip text-xs ring-1 ${badgeClass(status)}`}
                >
                  {method.toUpperCase()}: {status}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {links.length > 0 && (
        <div>
          <h2 className="label mb-2">Links found</h2>
          <ul className="space-y-2">
            {links.map((link, index) => {
              const label = typeof link.label === 'string' && link.label.trim()
                ? link.label.trim().toLowerCase()
                : 'unknown';
              const probability = formatPercent(link.probability);
              return (
                <li
                  key={`${link.display_url}-${index}`}
                  className="flex flex-wrap items-center gap-2 rounded-lg bg-slate-50 px-3 py-2 text-sm ring-1 ring-slate-200"
                >
                  <span className="min-w-0 flex-1 break-all font-mono text-slate-700">
                    {link.display_url}
                  </span>
                  <span className={`chip text-xs capitalize ring-1 ${riskClass(label)}`}>
                    {label}
                  </span>
                  <span className="text-xs text-slate-500">
                    Probability: {probability || 'unavailable'}
                  </span>
                </li>
              );
            })}
          </ul>
          <p className="mt-2 text-xs text-slate-500">Links are never opened by PhishGuard.</p>
        </div>
      )}

      {rules.length > 0 && (
        <div>
          <h2 className="label mb-2">Rule findings</h2>
          <ul className="space-y-2">
            {rules.map((rule, index) => {
              const severity = typeof rule.severity === 'string'
                ? rule.severity.toLowerCase()
                : 'unknown';
              return (
                <li key={`${rule.rule || rule.message}-${index}`} className="flex items-start gap-2 text-sm">
                  <span className={`chip shrink-0 text-xs capitalize ring-1 ${severityClass(severity)}`}>
                    {severity}
                  </span>
                  <span className="text-slate-700">{rule.message}</span>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {data.reputable === true && (
        <div>
          <span className="chip bg-emerald-100 text-emerald-800 ring-1 ring-emerald-200">
            Reputable domain
          </span>
        </div>
      )}

      {hasScore && (
        <p className="text-sm text-slate-600">
          <span className="font-semibold text-slate-700">How the score was built:</span>{' '}
          ML estimate {mlProbability}; final score {riskScore}. Rules and reputation adjust the ML estimate.
        </p>
      )}
    </section>
  );
}

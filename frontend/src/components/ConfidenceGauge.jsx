import { labelStyles } from './RiskBadge.jsx';

export default function ConfidenceGauge({
  label,
  riskScore,
  probabilityPhishing,
  needsReview = false,
}) {
  const s = labelStyles(label);
  const score = riskScore ?? probabilityPhishing;
  const pct = Math.max(0, Math.min(100, Number(score) || 0));
  const circumference = 2 * Math.PI * 52;
  const offset = circumference - (pct / 100) * circumference;
  const scoreTextClass = needsReview ? 'text-slate-600' : s.text;

  return (
    <div className="flex items-center gap-6">
      <div className="relative w-32 h-32 shrink-0">
        <svg viewBox="0 0 120 120" className="w-full h-full -rotate-90">
          <circle cx="60" cy="60" r="52" stroke="#e2e8f0" strokeWidth="10" fill="none" />
          <circle
            cx="60"
            cy="60"
            r="52"
            strokeWidth="10"
            fill="none"
            strokeLinecap="round"
            className={`transition-all duration-700 ${
              needsReview ? 'stroke-slate-400' :
              label === 'phishing' ? 'stroke-rose-500' :
              label === 'suspicious' ? 'stroke-amber-500' : 'stroke-emerald-500'
            }`}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="absolute inset-0 grid place-items-center">
          <div className="text-center">
            <div className={`text-2xl font-bold ${scoreTextClass}`}>{pct.toFixed(1)}%</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Risk score</div>
            {needsReview && (
              <div className="mt-0.5 text-[9px] leading-tight text-slate-500">
                Unreliable for this text
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="space-y-2 min-w-0">
        <div className="label">Risk probability (phishing)</div>
        <div className="h-2 bg-slate-200 rounded-full overflow-hidden w-56 max-w-full">
          <div
            className={`h-full bg-gradient-to-r ${s.accent}`}
            style={{ width: `${pct}%` }}
          />
        </div>
        <div className="text-xs text-slate-500">
          Estimated risk after ML, rules, and reputation checks.
        </div>
      </div>
    </div>
  );
}

export function labelStyles(label) {
  switch (label) {
    case 'phishing':
      return {
        ring: 'ring-rose-200',
        bg: 'bg-rose-50',
        text: 'text-rose-700',
        dot: 'bg-rose-500',
        accent: 'from-rose-500 to-red-600',
        title: 'Phishing',
      };
    case 'suspicious':
      return {
        ring: 'ring-amber-200',
        bg: 'bg-amber-50',
        text: 'text-amber-800',
        dot: 'bg-amber-500',
        accent: 'from-amber-400 to-orange-500',
        title: 'Suspicious',
      };
    default:
      return {
        ring: 'ring-emerald-200',
        bg: 'bg-emerald-50',
        text: 'text-emerald-700',
        dot: 'bg-emerald-500',
        accent: 'from-emerald-400 to-teal-500',
        title: 'Safe',
      };
  }
}

export default function RiskBadge({ label, size = 'md' }) {
  const s = labelStyles(label);
  const padding = size === 'lg' ? 'px-3 py-1 text-sm' : 'px-2.5 py-0.5 text-xs';
  return (
    <span className={`chip ${s.bg} ${s.text} ring-1 ${s.ring} ${padding}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${s.dot}`} />
      {s.title}
    </span>
  );
}

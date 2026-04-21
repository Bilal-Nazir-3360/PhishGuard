export default function HighlightedText({ text, spans }) {
  if (!text) return null;
  if (!Array.isArray(spans) || spans.length === 0) {
    return <p className="whitespace-pre-wrap text-sm text-slate-800 leading-relaxed">{text}</p>;
  }
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  const parts = [];
  let cursor = 0;
  sorted.forEach((s, i) => {
    if (s.start > cursor) {
      parts.push(<span key={`t-${i}`}>{text.slice(cursor, s.start)}</span>);
    }
    parts.push(
      <mark key={`m-${i}`} className="mark-suspicious" title="Suspicious phrase">
        {text.slice(s.start, s.end)}
      </mark>
    );
    cursor = s.end;
  });
  if (cursor < text.length) parts.push(<span key="tail">{text.slice(cursor)}</span>);
  return <p className="whitespace-pre-wrap text-sm text-slate-800 leading-relaxed">{parts}</p>;
}

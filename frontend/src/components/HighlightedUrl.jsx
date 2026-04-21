export default function HighlightedUrl({ url, tokens }) {
  if (!url) return null;
  if (!tokens || tokens.length === 0) {
    return <code className="text-sm break-all text-slate-800">{url}</code>;
  }
  const pieces = [];
  const lower = url.toLowerCase();
  const marks = new Array(url.length).fill(false);

  const sorted = [...tokens].sort((a, b) => b.length - a.length);
  for (const tok of sorted) {
    const t = tok.toLowerCase();
    let start = 0;
    while (true) {
      const idx = lower.indexOf(t, start);
      if (idx === -1) break;
      for (let i = idx; i < idx + t.length; i++) marks[i] = true;
      start = idx + t.length;
    }
  }

  let i = 0;
  while (i < url.length) {
    const flag = marks[i];
    let j = i;
    while (j < url.length && marks[j] === flag) j++;
    const chunk = url.slice(i, j);
    if (flag) {
      pieces.push(<mark key={`m-${i}`} className="mark-suspicious">{chunk}</mark>);
    } else {
      pieces.push(<span key={`s-${i}`}>{chunk}</span>);
    }
    i = j;
  }

  return <code className="text-sm break-all text-slate-800">{pieces}</code>;
}

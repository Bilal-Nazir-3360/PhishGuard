import { useEffect, useState } from 'react';
import { api } from '../lib/api.js';
import RiskBadge from '../components/RiskBadge.jsx';

function fmtDate(d) {
  try {
    return new Date(d).toLocaleString();
  } catch {
    return '';
  }
}

export default function HistoryPage() {
  const [items, setItems] = useState([]);
  const [stats, setStats] = useState(null);
  const [kind, setKind] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const [h, s] = await Promise.all([
        api.history(kind ? { kind } : {}),
        api.stats(),
      ]);
      setItems(h.items || []);
      setStats(s);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { load(); }, [kind]); // eslint-disable-line

  const remove = async (id) => {
    try {
      await api.deleteHistory(id);
      setItems((cur) => cur.filter((i) => String(i._id) !== String(id)));
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-bold">Scan History</h1>
          <p className="text-slate-600 mt-1">Your recent URL and email scans.</p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value)}
            className="input w-auto"
          >
            <option value="">All</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
          </select>
          <button className="btn-ghost" onClick={load}>Refresh</button>
        </div>
      </div>

      {stats && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { label: 'Total', value: stats.total, tone: 'text-slate-700' },
            { label: 'Phishing', value: stats.phishing, tone: 'text-rose-600' },
            { label: 'Suspicious', value: stats.suspicious, tone: 'text-amber-600' },
            { label: 'Safe', value: stats.safe, tone: 'text-emerald-600' },
          ].map((s) => (
            <div key={s.label} className="card p-4">
              <div className="label">{s.label}</div>
              <div className={`mt-1 text-2xl font-bold ${s.tone}`}>{s.value}</div>
            </div>
          ))}
        </div>
      )}

      {error && (
        <div className="rounded-lg bg-rose-50 text-rose-700 ring-1 ring-rose-200 px-3 py-2 text-sm">
          {error}
        </div>
      )}

      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead className="bg-slate-50 text-slate-500">
              <tr>
                <th className="text-left px-4 py-3 font-semibold">When</th>
                <th className="text-left px-4 py-3 font-semibold">Kind</th>
                <th className="text-left px-4 py-3 font-semibold">Risk</th>
                <th className="text-left px-4 py-3 font-semibold">Confidence</th>
                <th className="text-left px-4 py-3 font-semibold">Input</th>
                <th className="text-right px-4 py-3 font-semibold">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading && (
                <tr><td colSpan="6" className="px-4 py-6 text-center text-slate-500">Loading…</td></tr>
              )}
              {!loading && items.length === 0 && (
                <tr><td colSpan="6" className="px-4 py-6 text-center text-slate-500">No scans yet.</td></tr>
              )}
              {items.map((it) => (
                <tr key={it._id} className="hover:bg-slate-50/60">
                  <td className="px-4 py-3 text-slate-500">{fmtDate(it.createdAt)}</td>
                  <td className="px-4 py-3">
                    <span className="chip bg-slate-100 text-slate-700 capitalize">{it.kind}</span>
                  </td>
                  <td className="px-4 py-3"><RiskBadge label={it.label} /></td>
                  <td className="px-4 py-3 font-semibold text-slate-700">{Number(it.confidence).toFixed(1)}%</td>
                  <td className="px-4 py-3 max-w-md truncate" title={it.input}>{it.input}</td>
                  <td className="px-4 py-3 text-right">
                    <button className="btn-ghost text-rose-600" onClick={() => remove(it._id)}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

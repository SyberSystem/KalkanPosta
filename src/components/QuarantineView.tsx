import { useMemo, useState } from 'react';
import { RotateCcw, Search, ShieldAlert, Trash2 } from 'lucide-react';
import type { ThreatActionState, ThreatRecord } from '../types';

interface QuarantineViewProps {
  threats: ThreatRecord[];
  busyId: string | null;
  onRequestRestore: (record: ThreatRecord) => void;
  onDeleteRecord: (record: ThreatRecord) => void;
}

const ACTION_LABELS: Record<ThreatActionState, string> = {
  flagged: 'İşaretlendi',
  quarantined: 'Karantinada',
  trashed: 'Çöp Kutusunda',
  restored: 'Geri Yüklendi',
};

function formatDate(raw: unknown): string {
  if (!raw) return '—';
  try {
    const maybeTs = raw as { toDate?: () => Date };
    const date = typeof maybeTs.toDate === 'function' ? maybeTs.toDate() : new Date(String(raw));
    return new Intl.DateTimeFormat('tr-TR', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  } catch {
    return '—';
  }
}

export function QuarantineView({
  threats,
  busyId,
  onRequestRestore,
  onDeleteRecord,
}: QuarantineViewProps) {
  const [filter, setFilter] = useState<'all' | ThreatActionState>('all');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return threats.filter((t) => {
      if (filter !== 'all' && t.action !== filter) return false;
      if (!q) return true;
      return (
        t.subject.toLowerCase().includes(q) ||
        t.sender.toLowerCase().includes(q) ||
        t.summary.toLowerCase().includes(q)
      );
    });
  }, [threats, filter, search]);

  return (
    <div className="space-y-5">
      <section className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto">
          {(
            [
              { id: 'all', label: `Tümü (${threats.length})` },
              {
                id: 'quarantined',
                label: `Karantinada (${threats.filter((t) => t.action === 'quarantined').length})`,
              },
              {
                id: 'trashed',
                label: `Çöp Kutusunda (${threats.filter((t) => t.action === 'trashed').length})`,
              },
              {
                id: 'restored',
                label: `Geri Yüklendi (${threats.filter((t) => t.action === 'restored').length})`,
              },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer ${
                filter === tab.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <label htmlFor="quarantine-search" className="sr-only">
            Karantinada ara
          </label>
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            id="quarantine-search"
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Konu veya gönderici ara..."
            className="w-full pl-9 pr-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
          />
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <ShieldAlert className="w-6 h-6 text-slate-300 mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-800">Kayıtlı karantina veya silme işlemi yok</p>
            <p className="text-xs text-slate-500 mt-1">
              Gmail Taraması ekranından karantinaya aldığınız veya çöp kutusuna taşıdığınız iletiler burada listelenir.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-3 px-5">İleti ve Gönderici</th>
                  <th className="py-3 px-4 whitespace-nowrap">Durum</th>
                  <th className="py-3 px-4 whitespace-nowrap text-right">Risk</th>
                  <th className="py-3 px-4 whitespace-nowrap">Tarih</th>
                  <th className="py-3 px-5 text-right whitespace-nowrap">İşlem</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filtered.map((rec) => {
                  const isBusy = busyId === rec.gmailMessageId;
                  return (
                    <tr key={rec.id || rec.gmailMessageId} className="hover:bg-slate-50">
                      <td className="py-3.5 px-5 min-w-[240px]">
                        <p className="font-semibold text-slate-900 truncate max-w-md">{rec.subject}</p>
                        <p className="text-xs text-slate-500 truncate max-w-md mt-0.5">{rec.sender}</p>
                        <p className="text-xs text-slate-600 line-clamp-1 mt-1 max-w-lg">{rec.summary}</p>
                      </td>
                      <td className="py-3.5 px-4 text-xs font-medium text-slate-700 whitespace-nowrap">
                        {ACTION_LABELS[rec.action]}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono text-xs font-semibold tabular-nums whitespace-nowrap">
                        <span
                          className={
                            rec.severity === 'malicious'
                              ? 'text-red-700'
                              : rec.severity === 'suspicious'
                              ? 'text-amber-700'
                              : 'text-emerald-700'
                          }
                        >
                          {rec.riskScore}/100
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-xs font-mono text-slate-500 tabular-nums whitespace-nowrap">
                        {formatDate(rec.updatedAt || rec.receivedAt)}
                      </td>
                      <td className="py-3.5 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          {(rec.action === 'quarantined' || rec.action === 'trashed') && (
                            <button
                              type="button"
                              onClick={() => onRequestRestore(rec)}
                              disabled={isBusy}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 cursor-pointer disabled:opacity-50"
                            >
                              <RotateCcw className="w-3.5 h-3.5" />
                              Geri Yükle
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onDeleteRecord(rec)}
                            disabled={isBusy}
                            aria-label={`Kaydı kaldır: ${rec.subject}`}
                            className="p-1.5 text-slate-400 hover:text-red-600 cursor-pointer disabled:opacity-50"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

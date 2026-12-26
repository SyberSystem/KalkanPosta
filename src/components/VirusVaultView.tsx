import { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Lock,
  MailWarning,
  Paperclip,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import type { SecurityConfig, VaultSourceType, VirusVaultRecord } from '../types';

interface VirusVaultViewProps {
  records: VirusVaultRecord[];
  config: SecurityConfig;
  isScanningSpam: boolean;
  hasGmailPermission: boolean;
  savingConsent: boolean;
  onScanAndSealSpam: () => void;
  onToggleAutoVault: (nextVal: boolean) => void;
  onToggleAutoTrash: (nextVal: boolean) => void;
  onReauthorizeGmail: () => void;
}

const SOURCE_LABELS: Record<VaultSourceType, string> = {
  spam: 'Otomatik Spam',
  malware: 'Zararlı İçerik',
  phishing: 'Kimlik Avı',
  manual: 'Manuel Kilit',
};

function formatDate(raw: string | unknown): string {
  if (!raw) return '—';
  try {
    const maybeTs = raw as { toDate?: () => Date };
    const date = typeof maybeTs.toDate === 'function' ? maybeTs.toDate() : new Date(String(raw));
    return new Intl.DateTimeFormat('tr-TR', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  } catch {
    return '—';
  }
}

export function VirusVaultView({
  records,
  config,
  isScanningSpam,
  hasGmailPermission,
  savingConsent,
  onScanAndSealSpam,
  onToggleAutoVault,
  onToggleAutoTrash,
  onReauthorizeGmail,
}: VirusVaultViewProps) {
  const [sourceFilter, setSourceFilter] = useState<'all' | VaultSourceType>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const counts = useMemo(() => {
    const c = { all: records.length, spam: 0, malware: 0, phishing: 0, manual: 0 };
    for (const r of records) {
      c[r.source] = (c[r.source] || 0) + 1;
    }
    return c;
  }, [records]);

  const filtered = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return records.filter((item) => {
      if (sourceFilter !== 'all' && item.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        item.subject.toLowerCase().includes(q) ||
        item.sender.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.attachmentNames.some((a) => a.toLowerCase().includes(q))
      );
    });
  }, [records, sourceFilter, searchTerm]);

  return (
    <div className="space-y-6">
      {/* Large high-security Virüs Kasası hero panel */}
      <section className="bg-slate-950 text-white rounded-2xl border border-slate-800 p-6 lg:p-8">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex items-start gap-4 max-w-2xl">
            <div className="w-12 h-12 rounded-xl bg-red-600/20 border border-red-500/40 flex items-center justify-center shrink-0">
              <ShieldBan className="w-6 h-6 text-red-400" />
            </div>
            <div>
              <div className="flex items-center gap-2 text-xs font-medium text-red-300">
                <Lock className="w-3.5 h-3.5" />
                <span>Kilitli ve Silinemez Karantina Alanı</span>
              </div>
              <h2 className="font-display text-2xl font-bold tracking-tight mt-1.5">
                Virüs Kasası
              </h2>
              <p className="text-sm text-slate-300 mt-1.5 leading-relaxed">
                Bu alana mühürlenen spam, kimlik avı ve yüksek riskli tehdit kayıtları veritabanı
                güvenlik kuralları gereği <strong className="text-white">bir daha silinemez ve değiştirilemez</strong>.
                İlgili Gmail iletileri de gelen kutusundan ve spam klasöründen ayrılıp{' '}
                <span className="font-mono text-xs text-slate-200">KalkanPosta_VirusKasasi</span>{' '}
                etiketiyle izole edilir.
              </p>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row lg:flex-col items-stretch sm:items-center lg:items-end gap-4 shrink-0">
            <div className="flex items-center gap-6 px-5 py-3 bg-white/5 border border-white/10 rounded-xl">
              <div>
                <p className="text-[11px] text-slate-400">Mühürlü Kayıt</p>
                <p className="font-mono text-2xl font-semibold text-white tabular-nums mt-0.5">
                  {records.length}
                </p>
              </div>
              <div className="h-8 w-px bg-white/10" />
              <div>
                <p className="text-[11px] text-slate-400">Otomatik Kasa</p>
                <p
                  className={`text-sm font-semibold mt-1 ${
                    config.autoVaultEnabled ? 'text-emerald-400' : 'text-amber-300'
                  }`}
                >
                  {config.autoVaultEnabled ? 'Aktif' : 'Onay Bekliyor'}
                </p>
              </div>
            </div>

            {hasGmailPermission ? (
              <button
                type="button"
                onClick={onScanAndSealSpam}
                disabled={isScanningSpam}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-red-600 rounded-lg hover:bg-red-700 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
              >
                <RefreshCw className={`w-4 h-4 ${isScanningSpam ? 'animate-spin' : ''}`} />
                {isScanningSpam ? 'Spam Taranıyor...' : 'Spam Kutusunu Tara ve Kasaya Kilitle'}
              </button>
            ) : (
              <button
                type="button"
                onClick={onReauthorizeGmail}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-slate-900 bg-white rounded-lg hover:bg-slate-100 transition-colors cursor-pointer whitespace-nowrap"
              >
                <MailWarning className="w-4 h-4" />
                Spam Taraması İçin Gmail Bağla
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Explicit user permission checkbox panel */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Otomatik İşlem İzin Onayları
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Hiçbir otomatik karantina veya silme işlemi onay kutucuğunu işaretlemeden çalıştırılmaz.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <label className="flex items-start gap-3 p-4 rounded-xl border border-slate-200 bg-slate-50/70 hover:bg-slate-50 cursor-pointer transition-colors">
            <input
              type="checkbox"
              checked={Boolean(config.autoVaultEnabled)}
              disabled={savingConsent}
              onChange={(e) => onToggleAutoVault(e.target.checked)}
              className="mt-1 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600 cursor-pointer"
            />
            <div className="min-w-0">
              <p className="text-sm font-semibold text-slate-900">
                Otomatik Virüs Kasası ve Spam Yönlendirme İzni
              </p>
              <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                Bu kutucuğu onayladığınızda her taramada tespit edilen kritik tehditler ve Gmail
                spam iletileri otomatik olarak silinemez Virüs Kasası’na mühürlenir ve gelen
                kutusundan ayrılır.
              </p>
            </div>
          </label>

          <label className="flex items-start gap-3 p-4 rounded-xl border border-slate-200 bg-slate-50/70 hover:bg-slate-50 cursor-pointer transition-colors">
            <input
              type="checkbox"
              checked={Boolean(config.autoTrashEnabled)}
              disabled={savingConsent}
              onChange={(e) => onToggleAutoTrash(e.target.checked)}
              className="mt-1 h-4 w-4 rounded border-slate-300 text-red-600 focus:ring-red-600 cursor-pointer"
            />
            <div className="min-w-0">
              <p className="text-sm font-semibold text-slate-900">
                Kritik Tehditlerde Otomatik Çöp Kutusu İzni
              </p>
              <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                Onaylandığında (ek kimlik doğrulaması sonrası) kritik riskli iletiler kasaya
                kayıt altına alınır ve Gmail Çöp Kutusu’na taşınır (30 gün içinde kurtarılabilir).
              </p>
            </div>
          </label>
        </div>
      </section>

      {/* Filters & Search */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start overflow-x-auto max-w-full">
            {(
              [
                { id: 'all', label: `Tümü (${counts.all})` },
                { id: 'spam', label: `Spam (${counts.spam})` },
                { id: 'malware', label: `Zararlı (${counts.malware})` },
                { id: 'phishing', label: `Kimlik Avı (${counts.phishing})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSourceFilter(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                  sourceFilter === tab.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative w-full md:w-72">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Konu, gönderici veya ek ara..."
              className="w-full pl-9 pr-3.5 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
            />
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="p-12 text-center">
            <ShieldCheck className="w-10 h-10 text-slate-300 mx-auto mb-3" />
            <p className="text-sm font-semibold text-slate-800">
              {records.length === 0
                ? 'Virüs Kasası şu an boş'
                : 'Filtreye uygun mühürlü kayıt bulunamadı'}
            </p>
            <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto leading-relaxed">
              {records.length === 0
                ? 'Otomatik yönlendirme kutucuğunu işaretleyin veya “Spam Kutusunu Tara ve Kasaya Kilitle” düğmesini kullanarak tehditleri kalıcı korumaya alın.'
                : 'Arama metnini temizleyerek veya tüm kategorileri seçerek mühürlü kayıtları görüntüleyebilirsiniz.'}
            </p>
          </div>
        ) : (
          <ul className="divide-y divide-slate-200">
            {filtered.map((item) => {
              const rowKey = item.id || item.gmailMessageId;
              const isExpanded = expandedId === rowKey;
              return (
                <li key={rowKey} className="bg-white">
                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : rowKey)}
                    className="w-full px-6 py-4 text-left hover:bg-slate-50/70 transition-colors cursor-pointer"
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 text-xs flex-wrap">
                          <span className="inline-flex items-center gap-1 font-semibold text-red-700">
                            <ShieldAlert className="w-3.5 h-3.5" />
                            {SOURCE_LABELS[item.source]}
                          </span>
                          <span aria-hidden="true" className="text-slate-300">·</span>
                          <span className="font-mono text-slate-700 tabular-nums">
                            Risk {item.riskScore}/100
                          </span>
                          <span aria-hidden="true" className="text-slate-300">·</span>
                          <span className="inline-flex items-center gap-1 text-slate-500">
                            <Lock className="w-3 h-3" />
                            Silinemez
                          </span>
                        </div>
                        <p className="text-sm font-semibold text-slate-900 mt-1 truncate">
                          {item.subject}
                        </p>
                        <p className="text-xs text-slate-600 truncate mt-0.5">{item.sender}</p>
                      </div>

                      <div className="flex items-center gap-4 shrink-0">
                        <div className="text-right">
                          <p className="text-[11px] text-slate-400">Mühürlenme</p>
                          <p className="text-xs font-mono text-slate-600 tabular-nums">
                            {formatDate(item.sealedAt || item.createdAt)}
                          </p>
                        </div>
                        {isExpanded ? (
                          <ChevronUp className="w-4 h-4 text-slate-400" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-slate-400" />
                        )}
                      </div>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="px-6 pb-5 pt-1 bg-slate-50/60 border-t border-slate-100 space-y-3 text-xs">
                      <div>
                        <p className="font-semibold text-slate-800">Güvenlik Özeti</p>
                        <p className="text-slate-600 mt-1 leading-relaxed">{item.summary}</p>
                      </div>

                      {item.reasons.length > 0 && (
                        <div>
                          <p className="font-semibold text-slate-800">Tespit Gerekçeleri</p>
                          <ul className="mt-1 space-y-1 text-slate-700 list-disc pl-4">
                            {item.reasons.map((r, i) => (
                              <li key={i}>{r}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {item.attachmentNames.length > 0 && (
                        <div>
                          <p className="font-semibold text-slate-800 flex items-center gap-1">
                            <Paperclip className="w-3.5 h-3.5" />
                            Ek Dosyalar ({item.attachmentNames.length})
                          </p>
                          <p className="font-mono text-slate-700 mt-1 break-all">
                            {item.attachmentNames.join(' · ')}
                          </p>
                        </div>
                      )}

                      <div className="pt-2 border-t border-slate-200/80 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                        <span className="font-mono">
                          Gmail ID: {item.gmailMessageId} · Geliş: {formatDate(item.receivedAt)}
                        </span>
                        <span className="inline-flex items-center gap-1 font-medium text-slate-700">
                          <Lock className="w-3 h-3" />
                          Kalıcı koruma kaydı (silme/düzenleme kapalı)
                        </span>
                      </div>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

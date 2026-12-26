import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Paperclip,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { GmailScannedMessage, SeverityLevel } from '../types';
import { formatBytes } from '../utils/threatEngine';

interface GmailScannerViewProps {
  messages: GmailScannedMessage[];
  isScanning: boolean;
  scanError: string | null;
  lastScannedAt: string | null;
  scanScope: 'inbox' | 'attachments' | 'all' | 'quarantine';
  analyzingMessageId: string | null;
  busyActionId: string | null;
  hasGmailPermission: boolean;
  isReauthorizing: boolean;
  onReauthorizeGmail: () => void;
  onScopeChange: (scope: 'inbox' | 'attachments' | 'all' | 'quarantine') => void;
  onScan: () => void;
  onDeepAnalyze: (message: GmailScannedMessage) => void;
  onRequestQuarantine: (message: GmailScannedMessage) => void;
  onRequestTrash: (messages: GmailScannedMessage[]) => void;
}

function severityMeta(severity: SeverityLevel) {
  if (severity === 'malicious') {
    return { label: 'Kritik Tehdit', className: 'text-red-700', Icon: ShieldAlert };
  }
  if (severity === 'suspicious') {
    return { label: 'Şüpheli', className: 'text-amber-700', Icon: AlertTriangle };
  }
  return { label: 'Güvenli', className: 'text-emerald-700', Icon: CheckCircle2 };
}

function formatDate(iso: string): string {
  try {
    return new Intl.DateTimeFormat('tr-TR', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function GmailScannerView({
  messages,
  isScanning,
  scanError,
  lastScannedAt,
  scanScope,
  analyzingMessageId,
  busyActionId,
  hasGmailPermission,
  isReauthorizing,
  onReauthorizeGmail,
  onScopeChange,
  onScan,
  onDeepAnalyze,
  onRequestQuarantine,
  onRequestTrash,
}: GmailScannerViewProps) {
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);

  const filteredMessages = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return messages.filter((m) => {
      const effectiveSeverity = m.deepAnalysis?.severity || m.assessment.severity;
      if (severityFilter !== 'all' && effectiveSeverity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        m.subject.toLowerCase().includes(q) ||
        m.sender.toLowerCase().includes(q) ||
        m.snippet.toLowerCase().includes(q) ||
        m.attachments.some((a) => a.filename.toLowerCase().includes(q))
      );
    });
  }, [messages, severityFilter, searchTerm]);

  const activeMessage = useMemo(() => {
    if (!activeId) return filteredMessages[0] || null;
    return messages.find((m) => m.id === activeId) || filteredMessages[0] || null;
  }, [activeId, messages, filteredMessages]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const toggleSelectAll = () => {
    const visibleIds = filteredMessages.map((m) => m.id);
    const allSelected = visibleIds.length > 0 && visibleIds.every((id) => selectedIds.includes(id));
    if (allSelected) {
      setSelectedIds((prev) => prev.filter((id) => !visibleIds.includes(id)));
    } else {
      setSelectedIds(Array.from(new Set([...selectedIds, ...visibleIds])));
    }
  };

  const selectedMessages = messages.filter((m) => selectedIds.includes(m.id));
  const criticalMessages = messages.filter(
    (m) => (m.deepAnalysis?.severity || m.assessment.severity) === 'malicious'
  );
  const counts = {
    all: messages.length,
    malicious: criticalMessages.length,
    suspicious: messages.filter((m) => (m.deepAnalysis?.severity || m.assessment.severity) === 'suspicious').length,
    safe: messages.filter((m) => (m.deepAnalysis?.severity || m.assessment.severity) === 'safe').length,
  };

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <section className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col gap-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          {/* Scope tabs */}
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto">
            {(
              [
                { id: 'inbox', label: 'Gelen Kutusu' },
                { id: 'attachments', label: 'Ek Dosyalı' },
                { id: 'all', label: 'Tüm İletiler' },
                { id: 'quarantine', label: 'Karantina' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onScopeChange(item.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  scanScope === item.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-3">
            {selectedMessages.length > 0 && (
              <button
                type="button"
                onClick={() => onRequestTrash(selectedMessages)}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-white bg-red-600 rounded-lg hover:bg-red-700 transition-colors whitespace-nowrap cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Seçilenleri Sil ({selectedMessages.length})
              </button>
            )}
            <button
              type="button"
              onClick={onScan}
              disabled={isScanning}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
            >
              <RefreshCw className={`w-4 h-4 ${isScanning ? 'animate-spin' : ''}`} />
              {isScanning ? 'Taranıyor...' : 'Taramayı Başlat'}
            </button>
          </div>
        </div>

        {/* Search + Severity filters */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pt-3 border-t border-slate-100">
          <div className="relative flex-1 max-w-md">
            <label htmlFor="gmail-search" className="sr-only">
              E-postalarda ara
            </label>
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              id="gmail-search"
              type="search"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Konu, gönderici veya ek dosya ara..."
              className="w-full pl-9 pr-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto">
            {(
              [
                { id: 'all', label: `Tümü (${counts.all})` },
                { id: 'malicious', label: `Kritik (${counts.malicious})` },
                { id: 'suspicious', label: `Şüpheli (${counts.suspicious})` },
                { id: 'safe', label: `Güvenli (${counts.safe})` },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setSeverityFilter(f.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer ${
                  severityFilter === f.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      </section>

      {!hasGmailPermission && (
        <div
          role="alert"
          className="px-5 py-4 bg-amber-50 border border-amber-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <div className="text-sm text-amber-950">
            <p className="font-semibold">Gmail tarama izni henüz doğrulanmadı</p>
            <p className="text-xs text-amber-800 mt-0.5 leading-relaxed">
              Açılan Google izin ekranında Gmail okuma ve düzenleme kutucuğunu işaretleyip onaylayın; aksi halde e-postalar taranamaz.
            </p>
          </div>
          <button
            type="button"
            onClick={onReauthorizeGmail}
            disabled={isReauthorizing}
            className="px-4 py-2 text-xs font-semibold text-white bg-amber-700 rounded-lg hover:bg-amber-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
          >
            {isReauthorizing ? 'İzin alınıyor...' : 'Gmail İznini Ver'}
          </button>
        </div>
      )}

      {scanError && (
        <div
          role="alert"
          className="px-5 py-4 bg-red-50 border border-red-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <p className="text-sm text-red-800 leading-relaxed">{scanError}</p>
          <button
            type="button"
            onClick={onReauthorizeGmail}
            disabled={isReauthorizing}
            className="px-4 py-2 text-xs font-semibold text-white bg-red-700 rounded-lg hover:bg-red-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
          >
            {isReauthorizing ? 'Bağlanıyor...' : 'İzni Yeniden Onayla'}
          </button>
        </div>
      )}

      {criticalMessages.length > 0 && (
        <div
          role="alert"
          className="px-5 py-4 bg-red-50 border border-red-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-red-700 shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-semibold text-red-900">
                {criticalMessages.length} kritik tehdit tespit edildi
              </p>
              <p className="text-xs text-red-800 mt-0.5">
                Şüpheli ek veya kimlik avı bulgusu taşıyan iletileri inceleyip tek tıkla çöp kutusuna taşıyabilirsiniz.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onRequestTrash(criticalMessages)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-red-700 rounded-lg hover:bg-red-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Tüm Kritik Tehditleri Sil
          </button>
        </div>
      )}

      {/* Main split: Message table + Inspection panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <section className="xl:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-200 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <input
                type="checkbox"
                aria-label="Görünen tüm iletileri seç"
                checked={
                  filteredMessages.length > 0 &&
                  filteredMessages.every((m) => selectedIds.includes(m.id))
                }
                onChange={toggleSelectAll}
                className="w-4 h-4 rounded border-slate-300 text-blue-700 cursor-pointer"
              />
              <span className="text-xs font-semibold text-slate-700 tabular-nums">
                {filteredMessages.length} ileti listeleniyor
              </span>
            </div>
            {lastScannedAt && (
              <span className="text-xs font-mono text-slate-500 tabular-nums">
                Son tarama: {formatDate(lastScannedAt)}
              </span>
            )}
          </div>

          {isScanning ? (
            <div className="divide-y divide-slate-100">
              {[0, 1, 2, 3, 4].map((row) => (
                <div key={row} className="px-5 py-4 flex items-center gap-4 animate-pulse">
                  <div className="w-4 h-4 rounded bg-slate-200" />
                  <div className="flex-1 space-y-2">
                    <div className="h-3.5 w-3/5 bg-slate-200 rounded" />
                    <div className="h-3 w-2/5 bg-slate-100 rounded" />
                  </div>
                  <div className="h-3.5 w-12 bg-slate-200 rounded" />
                </div>
              ))}
            </div>
          ) : filteredMessages.length === 0 ? (
            <div className="px-6 py-16 text-center">
              <p className="text-sm font-medium text-slate-800">
                {messages.length === 0
                  ? 'Henüz taranmış Gmail iletisi yok'
                  : 'Arama veya filtreye uyan ileti bulunamadı'}
              </p>
              <p className="text-xs text-slate-500 mt-1.5 max-w-sm mx-auto">
                {messages.length === 0
                  ? 'Gerçek gelen kutunuzu güvenlik açısından incelemek için "Taramayı Başlat" düğmesine tıklayın.'
                  : 'Filtre seçimini değiştirerek diğer iletileri görüntüleyebilirsiniz.'}
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-slate-200">
              {filteredMessages.map((msg) => {
                const effScore = msg.deepAnalysis?.riskScore ?? msg.assessment.riskScore;
                const effSeverity = msg.deepAnalysis?.severity ?? msg.assessment.severity;
                const meta = severityMeta(effSeverity);
                const isSelected = activeMessage?.id === msg.id;

                return (
                  <li
                    key={msg.id}
                    className={`flex items-start gap-3 px-5 py-3.5 transition-colors ${
                      isSelected ? 'bg-blue-50/55' : 'hover:bg-slate-50'
                    }`}
                  >
                    <input
                      type="checkbox"
                      aria-label={`Seç: ${msg.subject}`}
                      checked={selectedIds.includes(msg.id)}
                      onChange={() => toggleSelect(msg.id)}
                      className="mt-1 w-4 h-4 rounded border-slate-300 text-blue-700 cursor-pointer shrink-0"
                    />

                    <button
                      type="button"
                      onClick={() => setActiveId(msg.id)}
                      className="flex-1 min-w-0 text-left cursor-pointer"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <p className="text-sm font-semibold text-slate-900 truncate">
                          {msg.subject}
                        </p>
                        <span className="font-mono text-xs font-semibold tabular-nums text-slate-700 shrink-0">
                          Risk {effScore}
                        </span>
                      </div>

                      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500">
                        <span className="truncate max-w-[230px]">{msg.sender}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">{formatDate(msg.receivedAt)}</span>
                        {msg.attachments.length > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="inline-flex items-center gap-1 text-slate-600 tabular-nums">
                              <Paperclip className="w-3 h-3" />
                              {msg.attachments.length} ek
                            </span>
                          </>
                        )}
                      </div>

                      <div className={`mt-1.5 inline-flex items-center gap-1.5 text-xs font-medium ${meta.className}`}>
                        <meta.Icon className="w-3.5 h-3.5 shrink-0" />
                        <span>{meta.label}</span>
                        {msg.quarantineState === 'quarantined' && (
                          <span className="text-slate-500 font-normal">· Karantinada</span>
                        )}
                        {msg.deepAnalysis && (
                          <span className="text-blue-700 font-normal">· Derin analiz yapıldı</span>
                        )}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Inspection panel */}
        <aside className="xl:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden">
          {!activeMessage ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-700">İnceleme paneli hazır</p>
              <p className="text-xs text-slate-500 mt-1">
                Tarama sonrası bir ileti seçtiğinizde başlıklar, ekler, bağlantılar ve tehdit bulguları burada açılır.
              </p>
            </div>
          ) : (
            (() => {
              const effScore = activeMessage.deepAnalysis?.riskScore ?? activeMessage.assessment.riskScore;
              const effSeverity = activeMessage.deepAnalysis?.severity ?? activeMessage.assessment.severity;
              const meta = severityMeta(effSeverity);
              const isAnalyzing = analyzingMessageId === activeMessage.id;
              const isBusy = busyActionId === activeMessage.id;

              return (
                <div>
                  <div className="px-6 py-5 border-b border-slate-200">
                    <div className={`inline-flex items-center gap-1.5 text-xs font-semibold ${meta.className}`}>
                      <meta.Icon className="w-4 h-4" />
                      <span>{meta.label}</span>
                      <span aria-hidden="true" className="text-slate-300">·</span>
                      <span className="font-mono tabular-nums text-slate-700">Risk Skoru {effScore}/100</span>
                    </div>
                    <h3 className="mt-2 text-base font-semibold text-slate-900 leading-snug">
                      {activeMessage.subject}
                    </h3>
                    <p className="mt-1.5 text-xs text-slate-600 break-all">
                      Gönderici: <span className="font-medium text-slate-800">{activeMessage.sender}</span>
                    </p>
                    {activeMessage.replyTo && (
                      <p className="mt-0.5 text-xs text-slate-600 break-all">
                        Yanıt Adresi: <span className="font-mono text-slate-800">{activeMessage.replyTo}</span>
                      </p>
                    )}
                    <p className="mt-0.5 text-xs text-slate-500 font-mono tabular-nums">
                      {formatDate(activeMessage.receivedAt)}
                    </p>
                  </div>

                  {/* Actions */}
                  <div className="px-6 py-3.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onDeepAnalyze(activeMessage)}
                      disabled={isAnalyzing || isBusy}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      {isAnalyzing ? 'İnceleniyor...' : 'Derin Analiz'}
                    </button>
                    <button
                      type="button"
                      onClick={() => onRequestQuarantine(activeMessage)}
                      disabled={isBusy}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-amber-800 bg-white border border-amber-300 rounded-lg hover:bg-amber-50 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
                    >
                      <Archive className="w-3.5 h-3.5" />
                      Karantinaya Al
                    </button>
                    <button
                      type="button"
                      onClick={() => onRequestTrash([activeMessage])}
                      disabled={isBusy}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-red-700 bg-white border border-red-300 rounded-lg hover:bg-red-50 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Çöp Kutusuna Taşı
                    </button>
                  </div>

                  <div className="p-6 space-y-5 text-sm">
                    {/* Deep analysis result if present */}
                    {activeMessage.deepAnalysis && (
                      <div className="pb-5 border-b border-slate-200 space-y-2">
                        <p className="text-xs font-semibold text-blue-700">
                          Yapay Zeka Derin Analiz Sonucu
                        </p>
                        <p className="text-sm font-semibold text-slate-900">
                          {activeMessage.deepAnalysis.verdict}
                        </p>
                        <p className="text-xs text-slate-600 leading-relaxed">
                          {activeMessage.deepAnalysis.summary}
                        </p>
                        {activeMessage.deepAnalysis.threats.length > 0 && (
                          <ul className="pt-1 space-y-1 text-xs text-red-800 list-disc pl-4">
                            {activeMessage.deepAnalysis.threats.map((t, i) => (
                              <li key={i}>{t}</li>
                            ))}
                          </ul>
                        )}
                        {activeMessage.deepAnalysis.recommendations.length > 0 && (
                          <ul className="pt-1 space-y-1 text-xs text-slate-700 list-disc pl-4">
                            {activeMessage.deepAnalysis.recommendations.map((r, i) => (
                              <li key={i}>{r}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}

                    {/* Heuristic assessment */}
                    <div>
                      <p className="text-xs font-semibold text-slate-900 mb-1.5">
                        Antivirüs Ön Tarama Değerlendirmesi
                      </p>
                      <p className="text-xs text-slate-600 leading-relaxed">
                        {activeMessage.assessment.summary}
                      </p>
                      {activeMessage.assessment.reasons.length > 0 && (
                        <ul className="mt-2.5 space-y-1.5 text-xs text-slate-700 list-disc pl-4">
                          {activeMessage.assessment.reasons.map((r, idx) => (
                            <li key={idx}>{r}</li>
                          ))}
                        </ul>
                      )}
                    </div>

                    {/* Attachments */}
                    {activeMessage.attachments.length > 0 && (
                      <div className="pt-4 border-t border-slate-200">
                        <p className="text-xs font-semibold text-slate-900 mb-2">
                          Ek Dosyalar ({activeMessage.attachments.length})
                        </p>
                        <ul className="divide-y divide-slate-100">
                          {activeMessage.attachments.map((att) => {
                            const isRisky = activeMessage.assessment.suspiciousAttachments.includes(
                              att.filename
                            );
                            return (
                              <li
                                key={att.attachmentId}
                                className="py-2 flex items-center justify-between gap-3 text-xs"
                              >
                                <span
                                  className={`truncate font-medium ${
                                    isRisky ? 'text-red-700' : 'text-slate-800'
                                  }`}
                                >
                                  {att.filename}
                                </span>
                                <span className="font-mono text-slate-500 tabular-nums shrink-0">
                                  {formatBytes(att.size)}
                                </span>
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}

                    {/* Detected URLs */}
                    {activeMessage.assessment.detectedUrls.length > 0 && (
                      <div className="pt-4 border-t border-slate-200">
                        <p className="text-xs font-semibold text-slate-900 mb-2">
                          İçerikte Algılanan Bağlantılar ({activeMessage.assessment.detectedUrls.length})
                        </p>
                        <ul className="space-y-1">
                          {activeMessage.assessment.detectedUrls.slice(0, 6).map((url, idx) => (
                            <li key={idx} className="text-xs font-mono text-slate-600 break-all">
                              {url}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Body preview */}
                    <div className="pt-4 border-t border-slate-200">
                      <p className="text-xs font-semibold text-slate-900 mb-1.5">İleti Önizlemesi</p>
                      <p className="text-xs text-slate-600 leading-relaxed whitespace-pre-wrap break-words">
                        {activeMessage.bodyPreview || activeMessage.snippet || 'Metin içeriği bulunamadı.'}
                      </p>
                    </div>
                  </div>
                </div>
              );
            })()
          )}
        </aside>
      </div>
    </div>
  );
}

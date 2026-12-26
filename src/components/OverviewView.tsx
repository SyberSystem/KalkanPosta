import {
  AlertTriangle,
  ArrowRight,
  FileSearch,
  Lock,
  MailCheck,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import type {
  DocumentAnalysisRecord,
  GmailScannedMessage,
  NavSection,
  ScanLogEntry,
  SecurityConfig,
  ThreatRecord,
} from '../types';
import { OverviewCharts } from './OverviewCharts';

interface OverviewViewProps {
  config: SecurityConfig;
  messages: GmailScannedMessage[];
  lastScannedAt: string | null;
  threats: ThreatRecord[];
  docHistory: DocumentAnalysisRecord[];
  logs: ScanLogEntry[];
  isScanning: boolean;
  onNavigate: (section: NavSection) => void;
  onRunScan: () => void;
}

function formatShortDate(raw: unknown): string {
  if (!raw) return '—';
  try {
    if (typeof raw === 'string') {
      return new Intl.DateTimeFormat('tr-TR', {
        day: '2-digit',
        month: 'short',
        hour: '2-digit',
        minute: '2-digit',
      }).format(new Date(raw));
    }
    const maybeTs = raw as { toDate?: () => Date };
    if (typeof maybeTs.toDate === 'function') {
      return new Intl.DateTimeFormat('tr-TR', {
        day: '2-digit',
        month: 'short',
        hour: '2-digit',
        minute: '2-digit',
      }).format(maybeTs.toDate());
    }
    return '—';
  } catch {
    return '—';
  }
}

export function OverviewView({
  config,
  messages,
  lastScannedAt,
  threats,
  docHistory,
  logs,
  isScanning,
  onNavigate,
  onRunScan,
}: OverviewViewProps) {
  const activeShields = [
    config.autoScanAttachments,
    config.phishingShield,
    config.linkInspector,
    config.blockDangerousExtensions,
    config.autoQuarantineLabel,
    config.doubleConfirmDelete,
  ].filter(Boolean).length;

  const flaggedInSession = messages.filter((m) => m.assessment.severity !== 'safe').length;
  const quarantinedCount = threats.filter((t) => t.action === 'quarantined').length;
  const trashedCount = threats.filter((t) => t.action === 'trashed').length;

  return (
    <div className="space-y-6">
      {/* Security lock status banner */}
      <section
        className={`rounded-xl border p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5 ${
          config.isLocked
            ? 'bg-emerald-50/70 border-emerald-200'
            : 'bg-amber-50/70 border-amber-200'
        }`}
      >
        <div className="flex items-start gap-4">
          {config.isLocked ? (
            <ShieldCheck className="w-7 h-7 text-emerald-700 shrink-0 mt-0.5" />
          ) : (
            <Unlock className="w-7 h-7 text-amber-700 shrink-0 mt-0.5" />
          )}
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              {config.isLocked
                ? 'Tüm güvenlik sistemleri kilitli ve aktif'
                : 'Güvenlik sistemleri henüz tam kilitlenmedi'}
            </h2>
            <p className="text-sm text-slate-700 mt-1 leading-relaxed max-w-2xl">
              {config.isLocked
                ? `${activeShields}/6 koruma kalkanı etkin durumda.${
                    config.lockedAt ? ` Son kilitleme: ${formatShortDate(config.lockedAt)}.` : ''
                  }`
                : 'Gmail izinleriniz aktif. Maksimum koruma için güvenlik kalkanlarını kilitleyip ayarları kilitleme ekranından etkinleştirin.'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('lockdown')}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-900 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Lock className="w-4 h-4" />
            {config.isLocked ? 'Kilit Ayarları' : 'Sistemleri Kilitle'}
          </button>
          <button
            type="button"
            onClick={onRunScan}
            disabled={isScanning}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
          >
            <MailCheck className="w-4 h-4" />
            {isScanning ? 'Taranıyor...' : 'Gmail Tara'}
          </button>
        </div>
      </section>

      {/* Clean single-level 4-column KPI strip */}
      <section className="bg-white border border-slate-200 rounded-xl grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-6">
          <p className="text-xs font-medium text-slate-500">Son Taramadaki İletiler</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {messages.length}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 tabular-nums">
            {lastScannedAt ? formatShortDate(lastScannedAt) : 'Henüz tarama yapılmadı'}
          </p>
        </div>

        <div className="p-6">
          <p className="text-xs font-medium text-slate-500">Tespit Edilen Şüpheli</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {flaggedInSession}
          </p>
          <p className="mt-1.5 text-xs text-slate-500">
            {flaggedInSession > 0 ? 'Karantina veya derin inceleme önerilir' : 'Riskli bulgu yok'}
          </p>
        </div>

        <div className="p-6">
          <p className="text-xs font-medium text-slate-500">Karantina / Çöp Kutusu</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {quarantinedCount} / {trashedCount}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 tabular-nums">
            Toplam kayıtlı tehdit: {threats.length}
          </p>
        </div>

        <div className="p-6">
          <p className="text-xs font-medium text-slate-500">İncelenen Belgeler</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">
            {docHistory.length}
          </p>
          <p className="mt-1.5 text-xs text-slate-500">
            PDF · DOCX · XLSX · PPTX
          </p>
        </div>
      </section>

      {/* Recharts threat categories & risk distribution */}
      <OverviewCharts
        messages={messages}
        threats={threats}
        docHistory={docHistory}
        onNavigate={onNavigate}
      />

      {/* Two-column workspace shortcuts + recent activity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h3 className="text-sm font-semibold text-slate-900">Hızlı Güvenlik İşlemleri</h3>
          </div>
          <div className="divide-y divide-slate-200">
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-50 transition-colors cursor-pointer"
            >
              <div className="flex items-start gap-3">
                <MailCheck className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-semibold text-slate-900">Gmail Gelen Kutusu Taraması</p>
                  <p className="text-xs text-slate-500 mt-0.5">
                    İletileri, gönderici doğrulamalarını ve ekleri gerçek zamanlı denetle
                  </p>
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />
            </button>

            <button
              type="button"
              onClick={() => onNavigate('documents')}
              className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-50 transition-colors cursor-pointer"
            >
              <div className="flex items-start gap-3">
                <FileSearch className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-semibold text-slate-900">Belge ve Dosya İnceleme</p>
                  <p className="text-xs text-slate-500 mt-0.5">
                    PDF, Word, Excel ve PowerPoint dosyalarını yükle ve risk analizi yap
                  </p>
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />
            </button>

            <button
              type="button"
              onClick={() => onNavigate('quarantine')}
              className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-50 transition-colors cursor-pointer"
            >
              <div className="flex items-start gap-3">
                <ShieldAlert className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-semibold text-slate-900">Karantina ve Silinenler</p>
                  <p className="text-xs text-slate-500 mt-0.5">
                    İşaretlenen tehditleri yönet veya yanlışlıkla taşınanları geri yükle
                  </p>
                </div>
              </div>
              <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />
            </button>
          </div>
        </section>

        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <h3 className="text-sm font-semibold text-slate-900">Son Güvenlik Olayları</h3>
            <button
              type="button"
              onClick={() => onNavigate('permissions')}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer whitespace-nowrap"
            >
              Tümünü Gör
            </button>
          </div>

          {logs.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <p className="text-sm font-medium text-slate-700">Henüz kayıtlı güvenlik olayı yok</p>
              <p className="text-xs text-slate-500 mt-1">
                İlk Gmail taramanızı başlattığınızda veya bir belge analiz ettiğinizde olaylar burada listelenir.
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-slate-200">
              {logs.slice(0, 6).map((log, idx) => (
                <li key={log.id || `${log.eventType}-${idx}`} className="px-6 py-3.5 flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-sm font-medium text-slate-900">
                      {log.severity === 'critical' ? (
                        <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
                      ) : log.severity === 'warning' ? (
                        <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0" />
                      ) : (
                        <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
                      )}
                      <span className="truncate">{log.title}</span>
                    </div>
                    <p className="text-xs text-slate-600 mt-0.5 line-clamp-2 pl-6">{log.details}</p>
                  </div>
                  <span className="text-xs font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                    {formatShortDate(log.createdAt)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

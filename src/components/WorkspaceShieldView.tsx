import { type ReactNode, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Calendar,
  CheckCircle2,
  ExternalLink,
  Gamepad2,
  HardDrive,
  KeyRound,
  Lock,
  MailCheck,
  MessageCircle,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import type {
  CalendarEventScanItem,
  ContactImpersonationAlert,
  DriveFileScanItem,
  SecurityConfig,
  SeverityLevel,
  TrustedContactItem,
  WorkspacePermissionState,
} from '../types';
import { computeShieldIntegrity } from '../utils/antiCheatShield';
import { formatBytes } from '../utils/threatEngine';
import { ExternalAppsShieldPanel } from './ExternalAppsShieldPanel';

export type UnifiedShieldTab =
  | 'gmail'
  | 'discord'
  | 'whatsapp'
  | 'drive'
  | 'calendar'
  | 'contacts'
  | 'scanner'
  | 'integrity';

interface WorkspaceShieldViewProps {
  config: SecurityConfig;
  emailVerified: boolean;
  firestoreConnected: boolean;
  permissions: WorkspacePermissionState;
  hasToken: boolean;
  gmailCount: number;
  gmailRiskyCount: number;
  gmailSlot: ReactNode;
  activeTab: UnifiedShieldTab;
  onTabChange: (tab: UnifiedShieldTab) => void;
  driveFiles: DriveFileScanItem[];
  calendarEvents: CalendarEventScanItem[];
  contacts: TrustedContactItem[];
  impersonationAlerts: ContactImpersonationAlert[];
  isScanning: boolean;
  scanError: string | null;
  lastScannedAt: string | null;
  isReauthorizing: boolean;
  onScanAllApps: () => void;
  onReauthorizeAllApps: () => void;
}

function riskLabel(severity: SeverityLevel) {
  if (severity === 'malicious') return { label: 'Kritik', className: 'text-red-700' };
  if (severity === 'suspicious') return { label: 'Şüpheli', className: 'text-amber-700' };
  return { label: 'Güvenli', className: 'text-emerald-700' };
}

function formatDate(raw: string): string {
  if (!raw) return '—';
  try {
    return new Intl.DateTimeFormat('tr-TR', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(raw));
  } catch {
    return '—';
  }
}

export function WorkspaceShieldView({
  config,
  emailVerified,
  firestoreConnected,
  permissions,
  hasToken,
  gmailCount,
  gmailRiskyCount,
  gmailSlot,
  activeTab,
  onTabChange,
  driveFiles,
  calendarEvents,
  contacts,
  impersonationAlerts,
  isScanning,
  scanError,
  lastScannedAt,
  isReauthorizing,
  onScanAllApps,
  onReauthorizeAllApps,
}: WorkspaceShieldViewProps) {
  const [discordConnected, setDiscordConnected] = useState(false);

  // Check Discord status on mount so header counter stays accurate on any tab
  useEffect(() => {
    let active = true;
    fetch('/api/auth/discord/status', { credentials: 'include' })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { connected?: boolean } | null) => {
        if (active && data && typeof data.connected === 'boolean') {
          setDiscordConnected(data.connected);
        }
      })
      .catch(() => {
        // Ignore transient status error
      });
    return () => {
      active = false;
    };
  }, []);

  const integrity = useMemo(
    () =>
      computeShieldIntegrity({
        emailVerified,
        config,
        permissions,
        firestoreConnected,
      }),
    [emailVerified, config, permissions, firestoreConnected],
  );

  const riskyDriveCount = driveFiles.filter((f) => f.severity !== 'safe').length;
  const riskyCalCount = calendarEvents.filter((e) => e.severity !== 'safe').length;

  const topTabs: Array<{
    id: UnifiedShieldTab;
    label: string;
    badge?: string;
    badgeTone?: 'risk' | 'ok' | 'neutral';
    Icon: typeof MailCheck;
  }> = [
    {
      id: 'gmail',
      label: 'Gmail',
      badge: gmailRiskyCount > 0 ? `${gmailRiskyCount}` : gmailCount > 0 ? `${gmailCount}` : undefined,
      badgeTone: gmailRiskyCount > 0 ? 'risk' : 'neutral',
      Icon: MailCheck,
    },
    {
      id: 'discord',
      label: 'Discord',
      badge: discordConnected ? 'Bağlı' : undefined,
      badgeTone: 'ok',
      Icon: Gamepad2,
    },
    {
      id: 'whatsapp',
      label: 'WhatsApp',
      Icon: MessageCircle,
    },
    {
      id: 'drive',
      label: 'Drive',
      badge: riskyDriveCount > 0 ? `${riskyDriveCount}` : driveFiles.length > 0 ? `${driveFiles.length}` : undefined,
      badgeTone: riskyDriveCount > 0 ? 'risk' : 'neutral',
      Icon: HardDrive,
    },
    {
      id: 'calendar',
      label: 'Takvim',
      badge: riskyCalCount > 0 ? `${riskyCalCount}` : calendarEvents.length > 0 ? `${calendarEvents.length}` : undefined,
      badgeTone: riskyCalCount > 0 ? 'risk' : 'neutral',
      Icon: Calendar,
    },
    {
      id: 'contacts',
      label: 'Kişiler',
      badge:
        impersonationAlerts.length > 0
          ? `${impersonationAlerts.length}`
          : contacts.length > 0
          ? `${contacts.length}`
          : undefined,
      badgeTone: impersonationAlerts.length > 0 ? 'risk' : 'neutral',
      Icon: Users,
    },
    {
      id: 'scanner',
      label: 'Mesaj / Link',
      Icon: Send,
    },
    {
      id: 'integrity',
      label: 'Bütünlük',
      badge: `${integrity.activeLayers}/${integrity.totalLayers}`,
      badgeTone: integrity.activeLayers === integrity.totalLayers ? 'ok' : 'neutral',
      Icon: Lock,
    },
  ];

  const integrityLayers = [
    {
      title: 'Ters Yönlü Unicode (RLO) ve Gizleme Engeli',
      detail: 'Dosya adlarında ve konu satırlarında uzantıyı gizleyen görünmez/ters yönlü karakterleri yakalar.',
      active: true,
    },
    {
      title: 'Kiril/Latin Homograf Taklit Avcısı',
      detail: 'Görsel olarak aynı görünen farklı alfabe karakterleriyle yapılan alan adı ve gönderici taklitlerini engeller.',
      active: true,
    },
    {
      title: 'Ek Dosya, Çift Uzantı ve Makro Kalkanı',
      detail: 'Gmail ve Google Drive üzerindeki çalıştırılabilir dosyaları (.exe, .ps1, .docm vb.) anında işaretler.',
      active: config.blockDangerousExtensions,
    },
    {
      title: 'Kimlik Avı, SPF/DKIM/DMARC Başlık Denetimi',
      detail: 'E-posta kimlik doğrulama başlıklarını ve yanıt adresi (Reply-To) uyumsuzluklarını kontrol eder.',
      active: config.phishingShield,
    },
    {
      title: 'Bağlantı ve IP Yönlendirme İnceleyici',
      detail: 'Doğrudan IP adresli, Punycode veya kısaltılmış şüpheli bağlantıları e-posta, sohbet ve takvim davetlerinde tespit eder.',
      active: config.linkInspector,
    },
    {
      title: 'Kişi Rehberi Çapraz Taklit Kontrolü',
      detail: 'Gelen e-postaların görünen adını Google Kişiler listenizdeki güvenilir kişilerle karşılaştırır.',
      active: hasToken && permissions.hasContactsReadonly,
    },
    {
      title: 'Sıkı Kimlik Doğrulama & Silinemez Virüs Kasası',
      detail: 'Kritik kilit ve silme işlemleri öncesinde yeniden Google/Şifre doğrulaması zorunlu tutulur.',
      active: config.strictIdentityCheck !== false,
    },
  ];

  const isExternalTab = activeTab === 'discord' || activeTab === 'whatsapp' || activeTab === 'scanner';

  return (
    <div className="space-y-5">
      {/* Unified Top Tab Bar — Gmail | Discord | WhatsApp | Drive | Takvim | Kişiler | Mesaj/Link | Bütünlük */}
      <nav
        aria-label="Uygulama kalkan sekmeleri"
        className="bg-white border border-slate-200 rounded-xl p-1.5 overflow-x-auto"
      >
        <div className="flex items-center gap-1 min-w-max" role="tablist">
          {topTabs.map(({ id, label, badge, badgeTone, Icon }) => {
            const selected = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => onTabChange(id)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                  selected
                    ? 'bg-slate-900 text-white shadow-xs'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{label}</span>
                {badge && (
                  <span
                    className={`px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded-md tabular-nums ${
                      selected
                        ? 'bg-white/20 text-white'
                        : badgeTone === 'risk'
                        ? 'bg-red-100 text-red-700'
                        : badgeTone === 'ok'
                        ? 'bg-emerald-100 text-emerald-700'
                        : 'bg-slate-100 text-slate-600'
                    }`}
                  >
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </nav>

      {/* Compact Anti-Cheat Integrity Strip */}
      <section className="bg-slate-950 text-white rounded-2xl border border-slate-800 px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center gap-3.5 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-emerald-300">
              <span>{integrity.tier}</span>
              <span className="text-slate-600">·</span>
              <span className="text-slate-300">#{integrity.checksum}</span>
              {lastScannedAt && (
                <>
                  <span className="text-slate-600 hidden sm:inline">·</span>
                  <span className="text-slate-400 hidden sm:inline">
                    Son tarama: {formatDate(lastScannedAt)}
                  </span>
                </>
              )}
            </div>
            <p className="text-xs text-slate-300 mt-0.5">
              Bütünlük:{' '}
              <strong className="font-mono text-white tabular-nums">{integrity.score}/100</strong>{' '}
              · Aktif Kalkan:{' '}
              <strong className="font-mono text-emerald-400 tabular-nums">
                {integrity.connectedAppsCount + (discordConnected ? 1 : 0) + 1}/6
              </strong>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onReauthorizeAllApps}
            disabled={isReauthorizing}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-900 bg-white rounded-lg hover:bg-slate-100 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
          >
            <KeyRound className="w-3.5 h-3.5" />
            {isReauthorizing ? 'Doğrulanıyor...' : 'Google İzinlerini Yenile'}
          </button>
          <button
            type="button"
            onClick={onScanAllApps}
            disabled={isScanning || !hasToken}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-emerald-600 rounded-lg hover:bg-emerald-700 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
            {isScanning ? 'Taranıyor...' : 'Google Uygulamalarını Tara'}
          </button>
        </div>
      </section>

      {scanError && activeTab !== 'gmail' && (
        <div
          role="alert"
          className="px-4 py-3 text-sm text-red-800 bg-red-50 border border-red-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <span>{scanError}</span>
          <button
            type="button"
            onClick={onReauthorizeAllApps}
            disabled={isReauthorizing}
            className="px-3.5 py-1.5 text-xs font-semibold text-white bg-red-700 rounded-lg hover:bg-red-800 whitespace-nowrap cursor-pointer"
          >
            İzinleri Onayla
          </button>
        </div>
      )}

      {/* Active Tab Content */}
      {activeTab === 'gmail' && gmailSlot}

      {isExternalTab && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6">
          <ExternalAppsShieldPanel
            controlledMode={activeTab}
            onDiscordConnectionChange={setDiscordConnected}
          />
        </section>
      )}

      {activeTab === 'drive' && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          {driveFiles.length === 0 ? (
            <div className="p-12 text-center">
              <HardDrive className="w-8 h-8 text-slate-300 mx-auto mb-3" />
              <p className="text-sm font-semibold text-slate-800">
                Henüz Google Drive taraması yapılmadı
              </p>
              <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
                {hasToken && permissions.hasDriveReadonly
                  ? '“Google Uygulamalarını Tara” düğmesine basarak Drive dosyalarınızı uzantı, RLO gizleme ve açık paylaşım risklerine karşı denetleyin.'
                  : 'Önce “Google İzinlerini Yenile” düğmesiyle Google Drive okuma iznini onaylayın.'}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-600">
                    <th className="py-3 px-5">Dosya</th>
                    <th className="py-3 px-4">Durum / Risk</th>
                    <th className="py-3 px-4">Paylaşım</th>
                    <th className="py-3 px-4">Bulgular</th>
                    <th className="py-3 px-5 text-right">Boyut</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {driveFiles.map((file) => {
                    const rl = riskLabel(file.severity);
                    return (
                      <tr key={file.id} className="hover:bg-slate-50">
                        <td className="py-3 px-5 font-medium text-slate-900 max-w-xs">
                          <div className="flex items-center gap-2">
                            <span className="truncate" title={file.name}>{file.name}</span>
                            {file.webViewLink && (
                              <a
                                href={file.webViewLink}
                                target="_blank"
                                rel="noopener noreferrer"
                                aria-label={`Drive'da aç: ${file.name}`}
                                className="text-slate-400 hover:text-blue-700 shrink-0"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            )}
                          </div>
                        </td>
                        <td className={`py-3 px-4 font-semibold whitespace-nowrap ${rl.className}`}>
                          {rl.label} · <span className="font-mono tabular-nums">{file.riskScore}</span>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap text-slate-600">
                          {file.sharedWithAnyone ? 'Herkese Açık' : 'Özel'}
                        </td>
                        <td className="py-3 px-4 text-slate-600 max-w-sm">
                          {file.reasons.length > 0 ? file.reasons[0] : 'Risk bulgusu yok.'}
                        </td>
                        <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {file.size > 0 ? formatBytes(file.size) : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {activeTab === 'calendar' && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          {calendarEvents.length === 0 ? (
            <div className="p-12 text-center">
              <Calendar className="w-8 h-8 text-slate-300 mx-auto mb-3" />
              <p className="text-sm font-semibold text-slate-800">
                Henüz Google Calendar taraması yapılmadı
              </p>
              <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
                {hasToken && permissions.hasCalendarReadonly
                  ? '“Google Uygulamalarını Tara” düğmesine basarak takvim davetlerinizdeki oltalama ve şüpheli bağlantıları denetleyin.'
                  : 'Önce “Google İzinlerini Yenile” düğmesiyle Google Calendar iznini onaylayın.'}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-600">
                    <th className="py-3 px-5">Etkinlik</th>
                    <th className="py-3 px-4">Düzenleyen</th>
                    <th className="py-3 px-4">Durum / Risk</th>
                    <th className="py-3 px-4">Bulgular</th>
                    <th className="py-3 px-5 text-right">Tarih</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {calendarEvents.map((ev) => {
                    const rl = riskLabel(ev.severity);
                    return (
                      <tr key={ev.id} className="hover:bg-slate-50">
                        <td className="py-3 px-5 font-medium text-slate-900 max-w-xs">
                          <div className="flex items-center gap-2">
                            <span className="truncate" title={ev.summary}>{ev.summary}</span>
                            {ev.htmlLink && (
                              <a
                                href={ev.htmlLink}
                                target="_blank"
                                rel="noopener noreferrer"
                                aria-label={`Takvimde aç: ${ev.summary}`}
                                className="text-slate-400 hover:text-blue-700 shrink-0"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-slate-600 truncate max-w-[180px]">
                          {ev.organizerEmail}
                        </td>
                        <td className={`py-3 px-4 font-semibold whitespace-nowrap ${rl.className}`}>
                          {rl.label} · <span className="font-mono tabular-nums">{ev.riskScore}</span>
                        </td>
                        <td className="py-3 px-4 text-slate-600 max-w-sm">
                          {ev.reasons.length > 0 ? ev.reasons[0] : 'Temiz davet.'}
                        </td>
                        <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {formatDate(ev.startTime)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {activeTab === 'contacts' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          {impersonationAlerts.length > 0 ? (
            <div className="space-y-3">
              <h3 className="text-sm font-semibold text-red-700 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4" />
                Kişi Taklidi (Impersonation) Uyarıları ({impersonationAlerts.length})
              </h3>
              <ul className="divide-y divide-red-200 border border-red-200 rounded-xl bg-red-50/60 overflow-hidden">
                {impersonationAlerts.map((alert) => (
                  <li key={alert.messageId} className="p-4 text-xs space-y-1">
                    <p className="font-semibold text-red-900">{alert.subject}</p>
                    <p className="text-red-800">{alert.reason}</p>
                    <p className="font-mono text-red-700">
                      Kayıtlı adres: {alert.trustedEmails.join(', ')}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <div className="p-10 text-center border border-dashed border-slate-200 rounded-xl bg-slate-50/60">
              <Users className="w-8 h-8 text-slate-300 mx-auto mb-3" />
              <p className="text-sm font-semibold text-slate-800">
                {contacts.length > 0
                  ? `${contacts.length} güvenilir kişi ile çapraz kontrol tamamlandı — taklit uyarısı yok`
                  : 'Henüz Google Kişiler listesi taranmadı'}
              </p>
              <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
                {hasToken && permissions.hasContactsReadonly
                  ? 'Gmail taraması yapıldığında gelen iletilerin görünen adları güvenilir kişi listenizle karşılaştırılır.'
                  : 'Önce “Google İzinlerini Yenile” düğmesiyle Google Kişiler iznini onaylayın.'}
              </p>
            </div>
          )}
        </section>
      )}

      {activeTab === 'integrity' && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <ul className="divide-y divide-slate-200">
            {integrityLayers.map((layer) => (
              <li
                key={layer.title}
                className="px-6 py-4 flex items-start justify-between gap-4"
              >
                <div>
                  <p className="text-sm font-semibold text-slate-900">{layer.title}</p>
                  <p className="text-xs text-slate-600 mt-0.5 leading-relaxed">{layer.detail}</p>
                </div>
                <span
                  className={`inline-flex items-center gap-1.5 text-xs font-semibold whitespace-nowrap shrink-0 ${
                    layer.active ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {layer.active ? (
                    <CheckCircle2 className="w-4 h-4" />
                  ) : (
                    <AlertTriangle className="w-4 h-4" />
                  )}
                  {layer.active ? 'Etkin' : 'Pasif'}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

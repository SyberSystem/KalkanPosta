import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Gamepad2,
  LogOut,
  MessageCircle,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { isTrustedOAuthOrigin } from '../lib/oauthOrigin';
import type { SeverityLevel } from '../types';
import {
  analyzeExternalMessageRisk,
  parseWhatsAppExport,
  type DiscordSecurityReport,
  type ExternalMessageScanResult,
  type ExternalPlatform,
  type WhatsAppExportAudit,
} from '../utils/externalAppShield';

interface ExternalAppsShieldPanelProps {
  onDiscordConnectionChange?: (connected: boolean) => void;
  defaultSubMode?: 'discord' | 'whatsapp' | 'scanner';
  controlledMode?: 'discord' | 'whatsapp' | 'scanner';
}

const BOT_AVATAR_URL = '/src/assets/images/kalkanposta_bot_avatar_1798229906614.jpg';

const PLATFORM_OPTIONS: Array<{ id: ExternalPlatform; label: string; placeholder: string }> = [
  {
    id: 'whatsapp',
    label: 'WhatsApp',
    placeholder:
      'Şüpheli WhatsApp mesajını, linki veya kargo/OTP/IBAN metnini buraya yapıştırın...',
  },
  {
    id: 'discord',
    label: 'Discord',
    placeholder:
      'Şüpheli Discord DM mesajını, sahte Nitro/Steam hediye veya davet linkini yapıştırın...',
  },
  {
    id: 'telegram',
    label: 'Telegram',
    placeholder:
      'Telegram kanal/DM mesajını, airdrop veya cüzdan bağlantısını buraya yapıştırın...',
  },
  {
    id: 'instagram',
    label: 'Instagram',
    placeholder:
      'Sahte telif hakkı, mavi tik veya hesap askıya alma DM metnini buraya yapıştırın...',
  },
  {
    id: 'sms',
    label: 'SMS / Diğer',
    placeholder: 'Şüpheli SMS, banka/icra/kargo mesajı veya kısaltılmış linki buraya yapıştırın...',
  },
];

function severityMeta(severity: SeverityLevel) {
  if (severity === 'malicious') {
    return { label: 'Kritik', text: 'text-red-700', box: 'bg-red-50 border-red-200 text-red-900' };
  }
  if (severity === 'suspicious') {
    return {
      label: 'Şüpheli',
      text: 'text-amber-700',
      box: 'bg-amber-50 border-amber-200 text-amber-900',
    };
  }
  return {
    label: 'Güvenli',
    text: 'text-emerald-700',
    box: 'bg-emerald-50 border-emerald-200 text-emerald-900',
  };
}

export function ExternalAppsShieldPanel({
  onDiscordConnectionChange,
  defaultSubMode = 'discord',
  controlledMode,
}: ExternalAppsShieldPanelProps) {
  const [internalSubMode, setInternalSubMode] = useState<'discord' | 'whatsapp' | 'scanner'>(
    defaultSubMode,
  );
  const subMode = controlledMode ?? internalSubMode;
  const setSubMode = setInternalSubMode;

  // Discord OAuth state
  const [discordConfigured, setDiscordConfigured] = useState<boolean | null>(null);
  const [discordConnected, setDiscordConnected] = useState(false);
  const [discordConnecting, setDiscordConnecting] = useState(false);
  const [discordScanning, setDiscordScanning] = useState(false);
  const [discordError, setDiscordError] = useState<string | null>(null);
  const [discordReport, setDiscordReport] = useState<DiscordSecurityReport | null>(null);
  const [copiedCallback, setCopiedCallback] = useState(false);

  const popupRef = useRef<Window | null>(null);
  const pollTimerRef = useRef<number | null>(null);

  // Instant message/link scanner state
  const [platform, setPlatform] = useState<ExternalPlatform>('whatsapp');
  const [senderInput, setSenderInput] = useState('');
  const [textInput, setTextInput] = useState('');
  const [fileNameInput, setFileNameInput] = useState('');
  const [scanResult, setScanResult] = useState<ExternalMessageScanResult | null>(null);
  const [scanHistory, setScanHistory] = useState<ExternalMessageScanResult[]>([]);
  const [scannerFormError, setScannerFormError] = useState<string | null>(null);

  // WhatsApp .txt export audit state
  const [waFileName, setWaFileName] = useState<string | null>(null);
  const [waAudit, setWaAudit] = useState<WhatsAppExportAudit | null>(null);
  const [waError, setWaError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const callbackUrl =
    typeof window !== 'undefined' ? `${window.location.origin}/auth/callback` : '/auth/callback';

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const refreshDiscordStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/discord/status', { credentials: 'include' });
      if (!res.ok) return;
      const data = (await res.json()) as { configured: boolean; connected: boolean };
      setDiscordConfigured(Boolean(data.configured));
      setDiscordConnected(Boolean(data.connected));
      onDiscordConnectionChange?.(Boolean(data.connected));
    } catch {
      setDiscordConfigured(false);
    }
  }, [onDiscordConnectionChange]);

  useEffect(() => {
    refreshDiscordStatus();
  }, [refreshDiscordStatus]);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (!isTrustedOAuthOrigin(event.origin)) return;
      if (!popupRef.current || event.source !== popupRef.current) return;
      if (event.data?.provider !== 'discord') return;

      if (event.data?.type === 'OAUTH_AUTH_SUCCESS') {
        stopPolling();
        popupRef.current = null;
        setDiscordConnecting(false);
        setDiscordError(null);
        setDiscordConnected(true);
        onDiscordConnectionChange?.(true);
      } else if (event.data?.type === 'OAUTH_AUTH_ERROR') {
        stopPolling();
        popupRef.current = null;
        setDiscordConnecting(false);
        setDiscordError(event.data.error || 'Discord bağlantısı reddedildi veya başarısız oldu.');
      }
    };

    window.addEventListener('message', handleMessage);
    return () => {
      window.removeEventListener('message', handleMessage);
      stopPolling();
    };
  }, [onDiscordConnectionChange, stopPolling]);

  const handleConnectDiscord = async () => {
    setDiscordError(null);
    setDiscordConnecting(true);
    try {
      const res = await fetch('/api/auth/discord/url', { credentials: 'include' });
      const data = (await res.json().catch(() => ({}))) as { url?: string; error?: string };
      if (!res.ok || !data.url) {
        setDiscordConnecting(false);
        setDiscordError(data.error || 'Discord yetkilendirme bağlantısı oluşturulamadı.');
        return;
      }

      const popup = window.open(data.url, 'discord_oauth_popup', 'width=540,height=740');
      if (!popup) {
        setDiscordConnecting(false);
        setDiscordError('Açılır pencere engellendi. Lütfen bu site için açılır pencerelere izin verin.');
        return;
      }

      popupRef.current = popup;
      stopPolling();
      pollTimerRef.current = window.setInterval(async () => {
        if (!popup.closed) return;
        stopPolling();
        popupRef.current = null;
        setDiscordConnecting(false);
        await refreshDiscordStatus();
      }, 500);
    } catch (err) {
      setDiscordConnecting(false);
      setDiscordError(err instanceof Error ? err.message : 'Discord bağlantı hatası.');
    }
  };

  const handleScanDiscord = async () => {
    setDiscordError(null);
    setDiscordScanning(true);
    try {
      const res = await fetch('/api/external/scan-discord', {
        method: 'POST',
        credentials: 'include',
      });
      const data = (await res.json().catch(() => ({}))) as DiscordSecurityReport & {
        error?: string;
        code?: string;
      };
      if (!res.ok) {
        if (data.code === 'DISCORD_NOT_CONNECTED' || data.code === 'DISCORD_TOKEN_EXPIRED') {
          setDiscordConnected(false);
          onDiscordConnectionChange?.(false);
        }
        setDiscordError(data.error || 'Discord güvenlik taraması başarısız oldu.');
        return;
      }
      setDiscordReport(data);
    } catch {
      setDiscordError('Discord sunucusuna ulaşılırken ağ hatası oluştu.');
    } finally {
      setDiscordScanning(false);
    }
  };

  const handleDisconnectDiscord = async () => {
    setDiscordError(null);
    try {
      await fetch('/api/auth/discord/logout', {
        method: 'POST',
        credentials: 'include',
      });
      setDiscordConnected(false);
      setDiscordReport(null);
      onDiscordConnectionChange?.(false);
    } catch {
      setDiscordError('Discord bağlantısı kesilirken hata oluştu.');
    }
  };

  const handleCopyCallback = async () => {
    try {
      await navigator.clipboard.writeText(callbackUrl);
      setCopiedCallback(true);
      window.setTimeout(() => setCopiedCallback(false), 2000);
    } catch {
      // Clipboard API unavailable
    }
  };

  const handleInstantScan = (e: React.FormEvent) => {
    e.preventDefault();
    setScannerFormError(null);
    if (!textInput.trim() && !fileNameInput.trim()) {
      setScannerFormError('Lütfen incelemek için mesaj metni, bağlantı veya dosya adı girin.');
      return;
    }
    const result = analyzeExternalMessageRisk({
      platform,
      sender: senderInput,
      text: textInput,
      fileName: fileNameInput,
    });
    setScanResult(result);
    setScanHistory((prev) => [result, ...prev].slice(0, 8));
  };

  const handleWhatsAppFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setWaError(null);
    setWaAudit(null);
    const file = e.target.files?.[0];
    if (!file) return;

    if (!file.name.toLowerCase().endsWith('.txt')) {
      setWaError('Lütfen WhatsApp uygulamasından dışa aktarılan .txt sohbet dosyasını seçin.');
      return;
    }
    if (file.size > 15 * 1024 * 1024) {
      setWaError('Sohbet yedeği dosyası en fazla 15 MB olabilir.');
      return;
    }

    try {
      const text = await file.text();
      const audit = parseWhatsAppExport(text);
      if (audit.totalMessages === 0) {
        setWaError(
          'Dosyada WhatsApp mesaj formatı bulunamadı. Lütfen “Sohbeti Dışa Aktar → Medyasız (.txt)” çıktısını yükleyin.',
        );
        return;
      }
      setWaFileName(file.name);
      setWaAudit(audit);
    } catch {
      setWaError('Dosya okunurken bir hata oluştu.');
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const activePlatformMeta =
    PLATFORM_OPTIONS.find((p) => p.id === platform) || PLATFORM_OPTIONS[0];

  return (
    <div className="space-y-5">
      {/* Sub-mode switcher (hidden when top-level tabs control this panel) */}
      {!controlledMode && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div
            className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
            role="tablist"
            aria-label="Harici uygulama koruma modları"
          >
            <button
              type="button"
              role="tab"
              aria-selected={subMode === 'discord'}
              onClick={() => setSubMode('discord')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                subMode === 'discord'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Gamepad2 className="w-3.5 h-3.5" />
              Discord Kalkanı
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subMode === 'whatsapp'}
              onClick={() => setSubMode('whatsapp')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                subMode === 'whatsapp'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <MessageCircle className="w-3.5 h-3.5" />
              WhatsApp Yedek Tarama
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subMode === 'scanner'}
              onClick={() => setSubMode('scanner')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                subMode === 'scanner'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Send className="w-3.5 h-3.5" />
              Mesaj &amp; Link Tarayıcı
            </button>
          </div>

          <p className="text-[11px] text-slate-500">
            Discord canlı OAuth destekler · WhatsApp/Telegram/Instagram uçtan uca şifreli olduğundan yerel tarama kullanılır.
          </p>
        </div>
      )}

      {/* 1. Discord Live OAuth & Guild Risk Shield */}
      {subMode === 'discord' && (
        <div className="space-y-4">
          <div className="p-5 rounded-xl border border-slate-200 bg-slate-50/70 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-start gap-4 max-w-2xl">
              <div className="shrink-0 flex flex-col items-center gap-1.5">
                <img
                  src={BOT_AVATAR_URL}
                  alt="KalkanPosta güvenlik botu avatarı"
                  referrerPolicy="no-referrer"
                  className="w-16 h-16 rounded-full object-cover border border-slate-300 shadow-xs"
                />
                <a
                  href={BOT_AVATAR_URL}
                  download="kalkanposta-bot-avatar.jpg"
                  className="inline-flex items-center gap-1 text-[10px] font-semibold text-indigo-700 hover:text-indigo-900 whitespace-nowrap"
                >
                  <Download className="w-3 h-3" />
                  Avatarı İndir
                </a>
              </div>
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Discord Hesap ve Sunucu Güvenlik Kalkanı
                  </h3>
                  {discordConnected ? (
                    <span className="text-[11px] font-semibold text-emerald-700">Bağlı</span>
                  ) : (
                    <span className="text-[11px] font-medium text-slate-500">
                      {discordConfigured === false ? 'OAuth Kurulumu Bekleniyor' : 'Bağlı Değil'}
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">
                  Discord hesabınızı bağladığınızda 2FA durumu, e-posta doğrulaması ve katıldığınız
                  sunuculardaki sahte Nitro, hile/crack, kripto spam ve Unicode maskeleme riskleri
                  denetlenir. Özel DM içerikleri Discord gizlilik kuralları gereği OAuth ile okunamaz;
                  şüpheli DM’leri “Mesaj &amp; Link Tarayıcı” sekmesinde kontrol edebilirsiniz.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {!discordConnected ? (
                <button
                  type="button"
                  onClick={handleConnectDiscord}
                  disabled={discordConnecting || discordConfigured === false}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-indigo-600 rounded-lg hover:bg-indigo-700 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  <Gamepad2 className="w-3.5 h-3.5" />
                  {discordConnecting ? 'Bağlanıyor...' : 'Discord ile Bağlan'}
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={handleScanDiscord}
                    disabled={discordScanning}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-600 rounded-lg hover:bg-emerald-700 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${discordScanning ? 'animate-spin' : ''}`} />
                    {discordScanning ? 'Taranıyor...' : 'Hesabı ve Sunucuları Tara'}
                  </button>
                  <button
                    type="button"
                    onClick={handleDisconnectDiscord}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    Bağlantıyı Kes
                  </button>
                </>
              )}
            </div>
          </div>

          {discordConfigured === false && (
            <div className="p-4 rounded-xl border border-amber-200 bg-amber-50/70 text-xs text-amber-900 space-y-2.5">
              <p className="font-semibold flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                Canlı Discord bağlantısı için tek seferlik uygulama anahtarları gerekiyor
              </p>
              <p className="text-amber-800 leading-relaxed">
                Discord Developer Portal’dan bir uygulama oluşturup aşağıdaki geri dönüş adresini
                ekleyin, ardından <strong className="font-semibold">DISCORD_CLIENT_ID</strong> ve{' '}
                <strong className="font-semibold">DISCORD_CLIENT_SECRET</strong> değerlerini AI
                Studio <strong className="font-semibold">Settings &gt; Secrets</strong> bölümüne
                kaydedin.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <code className="px-2.5 py-1.5 rounded-md bg-white border border-amber-200 font-mono text-[11px] text-slate-800 break-all">
                  {callbackUrl}
                </code>
                <button
                  type="button"
                  onClick={handleCopyCallback}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-semibold bg-white border border-amber-300 rounded-md hover:bg-amber-100 cursor-pointer"
                >
                  <Copy className="w-3 h-3" />
                  {copiedCallback ? 'Kopyalandı' : 'Adresi Kopyala'}
                </button>
                <a
                  href="https://discord.com/developers/applications"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-semibold text-indigo-700 hover:underline"
                >
                  Discord Portal
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>
            </div>
          )}

          {discordError && (
            <div
              role="alert"
              className="px-4 py-3 text-xs text-red-800 bg-red-50 border border-red-200 rounded-xl"
            >
              {discordError}
            </div>
          )}

          {discordReport && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="p-4 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Hesap</p>
                  <p className="text-sm font-semibold text-slate-900 mt-1">
                    {discordReport.user.globalName} (@{discordReport.user.username})
                  </p>
                  <p className="text-xs mt-1 text-slate-600">
                    2FA:{' '}
                    <strong
                      className={
                        discordReport.user.mfaEnabled ? 'text-emerald-700' : 'text-red-700'
                      }
                    >
                      {discordReport.user.mfaEnabled ? 'Açık' : 'Kapalı'}
                    </strong>{' '}
                    · E-posta:{' '}
                    <strong
                      className={
                        discordReport.user.emailVerified ? 'text-emerald-700' : 'text-amber-700'
                      }
                    >
                      {discordReport.user.emailVerified ? 'Doğrulanmış' : 'Doğrulanmamış'}
                    </strong>
                  </p>
                </div>
                <div className="p-4 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Hesap Risk Puanı</p>
                  <p
                    className={`font-mono text-2xl font-semibold mt-0.5 tabular-nums ${
                      severityMeta(discordReport.accountSeverity).text
                    }`}
                  >
                    {discordReport.accountRiskScore}/100
                  </p>
                </div>
                <div className="p-4 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Taranan Sunucu</p>
                  <p className="font-mono text-2xl font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {discordReport.guilds.length}
                  </p>
                </div>
              </div>

              {discordReport.accountFindings.length > 0 && (
                <ul className="p-4 rounded-xl border border-amber-200 bg-amber-50/70 space-y-1.5 text-xs text-amber-900">
                  {discordReport.accountFindings.map((f) => (
                    <li key={f} className="flex items-start gap-2">
                      <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" />
                      <span>{f}</span>
                    </li>
                  ))}
                </ul>
              )}

              {discordReport.guilds.length > 0 && (
                <div className="overflow-x-auto border border-slate-200 rounded-xl">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-600">
                        <th className="py-2.5 px-4">Sunucu</th>
                        <th className="py-2.5 px-4">Yetki</th>
                        <th className="py-2.5 px-4">Risk</th>
                        <th className="py-2.5 px-4">Bulgu</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-xs">
                      {discordReport.guilds.slice(0, 40).map((g) => {
                        const sm = severityMeta(g.severity);
                        return (
                          <tr key={g.id} className="hover:bg-slate-50">
                            <td className="py-2.5 px-4 font-medium text-slate-900">{g.name}</td>
                            <td className="py-2.5 px-4 text-slate-600 whitespace-nowrap">
                              {g.isOwner ? 'Kurucu' : g.hasAdminPerm ? 'Yönetici' : 'Üye'}
                            </td>
                            <td className={`py-2.5 px-4 font-semibold whitespace-nowrap ${sm.text}`}>
                              {sm.label} · <span className="font-mono tabular-nums">{g.riskScore}</span>
                            </td>
                            <td className="py-2.5 px-4 text-slate-600">
                              {g.reasons[0] || 'Temiz görünüyor.'}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 2. WhatsApp Export (.txt) Local Privacy Scanner */}
      {subMode === 'whatsapp' && (
        <div className="space-y-4">
          <div className="p-6 rounded-xl border border-dashed border-slate-300 bg-slate-50/70 text-center space-y-3">
            <MessageCircle className="w-8 h-8 text-emerald-600 mx-auto" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                WhatsApp Sohbet Yedeği (.txt) Yerel Güvenlik Tarayıcısı
              </h3>
              <p className="text-xs text-slate-600 mt-1 max-w-xl mx-auto leading-relaxed">
                WhatsApp kişisel mesajları uçtan uca şifrelidir ve web sitelerine otomatik okuma
                izni vermez. Uygulamadan{' '}
                <strong className="font-semibold">Sohbeti Dışa Aktar → Medyasız (.txt)</strong>{' '}
                dosyasını seçerek 6 haneli kod avı, sahte kargo, IBAN ve zararlı linkleri
                tarayıcınızda tamamen yerel olarak (sunucuya yüklemeden) tarayın.
              </p>
            </div>
            <div>
              <input
                ref={fileInputRef}
                type="file"
                accept=".txt,text/plain"
                onChange={handleWhatsAppFileChange}
                className="sr-only"
                id="whatsapp-export-input"
              />
              <label
                htmlFor="whatsapp-export-input"
                className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-emerald-600 rounded-lg hover:bg-emerald-700 transition-colors cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                WhatsApp .txt Dosyası Seç ve Tara
              </label>
            </div>
            {waFileName && (
              <p className="text-[11px] font-mono text-slate-500">
                <FileText className="w-3 h-3 inline mr-1" />
                İncelenen dosya: {waFileName}
              </p>
            )}
          </div>

          {waError && (
            <div
              role="alert"
              className="px-4 py-3 text-xs text-red-800 bg-red-50 border border-red-200 rounded-xl"
            >
              {waError}
            </div>
          )}

          {waAudit && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3.5 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Toplam Mesaj</p>
                  <p className="font-mono text-xl font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {waAudit.totalMessages}
                  </p>
                </div>
                <div className="p-3.5 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Güvenli</p>
                  <p className="font-mono text-xl font-semibold text-emerald-700 mt-0.5 tabular-nums">
                    {waAudit.safeCount}
                  </p>
                </div>
                <div className="p-3.5 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Şüpheli</p>
                  <p className="font-mono text-xl font-semibold text-amber-700 mt-0.5 tabular-nums">
                    {waAudit.suspiciousCount}
                  </p>
                </div>
                <div className="p-3.5 rounded-xl border border-slate-200 bg-white">
                  <p className="text-[11px] text-slate-500">Kritik Tehdit</p>
                  <p className="font-mono text-xl font-semibold text-red-700 mt-0.5 tabular-nums">
                    {waAudit.maliciousCount}
                  </p>
                </div>
              </div>

              {waAudit.flaggedMessages.length === 0 ? (
                <div className="p-5 rounded-xl border border-emerald-200 bg-emerald-50 text-xs text-emerald-800 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>Taranan sohbet yedeğinde şüpheli veya zararlı mesaj tespit edilmedi.</span>
                </div>
              ) : (
                <div className="overflow-x-auto border border-slate-200 rounded-xl">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-600">
                        <th className="py-2.5 px-4">Tarih / Satır</th>
                        <th className="py-2.5 px-4">Gönderen</th>
                        <th className="py-2.5 px-4">Risk</th>
                        <th className="py-2.5 px-4">Mesaj / Bulgu</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-xs">
                      {waAudit.flaggedMessages.map((m) => {
                        const sm = severityMeta(m.severity);
                        return (
                          <tr key={`${m.lineNumber}-${m.timestamp}`} className="hover:bg-slate-50">
                            <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap">
                              {m.timestamp}
                              <span className="block text-[10px] text-slate-400">
                                Satır {m.lineNumber}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                              {m.sender}
                            </td>
                            <td className={`py-2.5 px-4 font-semibold whitespace-nowrap ${sm.text}`}>
                              {sm.label} · <span className="font-mono tabular-nums">{m.riskScore}</span>
                            </td>
                            <td className="py-2.5 px-4 space-y-1 max-w-md">
                              <p className="text-slate-800 truncate" title={m.text}>
                                {m.text}
                              </p>
                              <p className="text-[11px] text-slate-500">{m.reasons[0]}</p>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 3. Real-Time Multi-Platform Message / Link Scanner */}
      {subMode === 'scanner' && (
        <div className="space-y-4">
          <form onSubmit={handleInstantScan} className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              {PLATFORM_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setPlatform(opt.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors cursor-pointer whitespace-nowrap ${
                    platform === opt.id
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="ext-sender" className="block text-xs font-medium text-slate-700 mb-1">
                  Gönderen (isteğe bağlı)
                </label>
                <input
                  id="ext-sender"
                  type="text"
                  value={senderInput}
                  onChange={(e) => setSenderInput(e.target.value)}
                  placeholder="Örn: +90 5xx..., @kullanici veya sunucu adı"
                  className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                />
              </div>
              <div>
                <label htmlFor="ext-filename" className="block text-xs font-medium text-slate-700 mb-1">
                  Ek Dosya Adı (isteğe bağlı)
                </label>
                <input
                  id="ext-filename"
                  type="text"
                  value={fileNameInput}
                  onChange={(e) => setFileNameInput(e.target.value)}
                  placeholder="Örn: kargo_takip.apk, oyun_beta.exe, fatura.pdf.scr"
                  className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                />
              </div>
            </div>

            <div>
              <label htmlFor="ext-message" className="block text-xs font-medium text-slate-700 mb-1">
                Mesaj Metni veya Şüpheli Bağlantı
              </label>
              <textarea
                id="ext-message"
                rows={4}
                value={textInput}
                onChange={(e) => setTextInput(e.target.value)}
                placeholder={activePlatformMeta.placeholder}
                className="w-full px-3 py-2.5 text-xs bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 resize-y"
              />
            </div>

            {scannerFormError && (
              <p role="alert" className="text-xs text-red-700 font-medium">
                {scannerFormError}
              </p>
            )}

            <button
              type="submit"
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" />
              {activePlatformMeta.label} İçeriğini Tara
            </button>
          </form>

          {scanResult && (
            <div className={`p-4 rounded-xl border space-y-2.5 ${severityMeta(scanResult.severity).box}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-semibold">{scanResult.verdict}</p>
                <span className="font-mono text-sm font-bold tabular-nums">
                  Risk: {scanResult.riskScore}/100
                </span>
              </div>

              {scanResult.reasons.length > 0 && (
                <ul className="list-disc list-inside space-y-1 text-xs">
                  {scanResult.reasons.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ul>
              )}

              {scanResult.recommendations.length > 0 && (
                <div className="pt-2 border-t border-current/15 text-xs space-y-1">
                  <p className="font-semibold">Önerilen Adım:</p>
                  <p>{scanResult.recommendations[0]}</p>
                </div>
              )}
            </div>
          )}

          {scanHistory.length > 1 && (
            <div className="pt-2 space-y-2">
              <p className="text-xs font-semibold text-slate-700">Bu Oturumdaki Son Taramalar</p>
              <ul className="divide-y divide-slate-200 border border-slate-200 rounded-xl overflow-hidden text-xs">
                {scanHistory.map((item, idx) => {
                  const sm = severityMeta(item.severity);
                  return (
                    <li
                      key={`${item.scannedAt}-${idx}`}
                      className="px-4 py-2.5 flex items-center justify-between gap-3 bg-white"
                    >
                      <div className="min-w-0">
                        <span className="font-semibold uppercase text-[10px] text-slate-500 mr-2">
                          {item.platform}
                        </span>
                        <span className="text-slate-800 truncate inline-block max-w-md align-bottom">
                          {item.textPreview || item.sender}
                        </span>
                      </div>
                      <span className={`font-semibold whitespace-nowrap shrink-0 ${sm.text}`}>
                        {sm.label} · <span className="font-mono tabular-nums">{item.riskScore}</span>
                      </span>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

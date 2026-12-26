import type { User } from 'firebase/auth';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Fingerprint,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import firebaseConfig from '../../firebase-applet-config.json';
import type { ScanLogEntry } from '../types';

interface PermissionsViewProps {
  user: User;
  hasGmailToken: boolean;
  hasGmailModifyScope: boolean;
  hasDriveReadonly?: boolean;
  hasCalendarReadonly?: boolean;
  hasContactsReadonly?: boolean;
  firestoreStatus: 'connected' | 'offline' | 'error';
  analyzerReady: boolean;
  logs: ScanLogEntry[];
  lastReverifiedAt: string | null;
  onRefreshPermissions: () => void;
  onVerifyIdentity: () => void;
  isRefreshing: boolean;
}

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

export function PermissionsView({
  user,
  hasGmailToken,
  hasGmailModifyScope,
  hasDriveReadonly = false,
  hasCalendarReadonly = false,
  hasContactsReadonly = false,
  firestoreStatus,
  analyzerReady,
  logs,
  lastReverifiedAt,
  onRefreshPermissions,
  onVerifyIdentity,
  isRefreshing,
}: PermissionsViewProps) {
  const projectId = firebaseConfig.projectId;
  const firebaseSettingsUrl = `https://console.firebase.google.com/project/${projectId}/settings/general`;
  const oauthConsentUrl = `https://console.cloud.google.com/apis/credentials/consent?project=${projectId}`;
  const providerLabels = user.providerData
    .map((p) => (p.providerId === 'google.com' ? 'Google' : p.providerId === 'password' ? 'E-posta / Şifre' : p.providerId))
    .join(', ');

  const checks = [
    {
      title: 'Firebase Kimlik Doğrulama',
      detail: user.email ? `${user.email} olarak doğrulandı.` : 'Oturum açık.',
      ok: true,
    },
    {
      title: 'E-posta Adresi Doğrulaması',
      detail: user.emailVerified
        ? 'Doğrulanmış hesap ile güvenlik kuralları etkin.'
        : 'E-posta adresi henüz doğrulanmamış. Gelen kutunuzdaki doğrulama bağlantısına tıklayın.',
      ok: user.emailVerified,
    },
    {
      title: 'Gmail Okuma ve Düzenleme İzni',
      detail:
        hasGmailToken && hasGmailModifyScope
          ? 'Gmail tarama, Virüs Kasası etiketleme ve onaylı silme yetkisi aktif. Oturum boyunca tekrar izin istenmez.'
          : hasGmailToken
          ? 'Oturum belirteci mevcut ancak Gmail erişim kutucuğu işaretlenmedi. "Gmail İznini Yenile" düğmesine basıp Gmail kutucuğunu işaretleyin.'
          : 'Gmail erişim anahtarı aktif değil veya süresi doldu. Tarayıcı güvenliği gereği Google belirteçleri yaklaşık 1 saat sonra yenilenir.',
      ok: hasGmailToken && hasGmailModifyScope,
    },
    {
      title: 'Google Drive Koruma İzni',
      detail:
        hasGmailToken && hasDriveReadonly
          ? 'Drive dosyaları uzantı, gizleme ve herkese açık paylaşım risklerine karşı taranabilir.'
          : 'Google Drive okuma izni henüz aktif değil. "Gmail İznini Yenile" düğmesinden tüm izinleri onaylayın.',
      ok: hasGmailToken && hasDriveReadonly,
    },
    {
      title: 'Google Calendar Koruma İzni',
      detail:
        hasGmailToken && hasCalendarReadonly
          ? 'Takvim davetlerindeki oltalama ve şüpheli bağlantılar taranabilir.'
          : 'Google Calendar okuma izni henüz aktif değil.',
      ok: hasGmailToken && hasCalendarReadonly,
    },
    {
      title: 'Google Kişiler Taklit Denetim İzni',
      detail:
        hasGmailToken && hasContactsReadonly
          ? 'Gönderici adları güvenilir kişi listenizle çapraz kontrol edilebilir.'
          : 'Google Kişiler okuma izni henüz aktif değil.',
      ok: hasGmailToken && hasContactsReadonly,
    },
    {
      title: 'Discord, WhatsApp ve Sohbet Kalkanı',
      detail:
        'Çoklu Kalkan ekranından Discord OAuth hesabı/sunucu denetimi, yerel WhatsApp .txt yedek taraması ve Telegram/Instagram/SMS anlık link kontrolü kullanılabilir.',
      ok: true,
    },
    {
      title: 'Firestore Güvenli Veri Saklama',
      detail:
        firestoreStatus === 'connected'
          ? 'Kullanıcıya özel izole veritabanı ve silinemez Virüs Kasası kuralları aktif.'
          : 'Bağlantı çevrimdışı veya yapılandırma hatası var.',
      ok: firestoreStatus === 'connected',
    },
    {
      title: 'Dosya ve Tehdit Analiz Motoru',
      detail: analyzerReady
        ? 'Tüm dosya türleri (.exe dahil, en fazla 10 GB) yerel imza ve yapay zeka inceleme hattı hazır.'
        : 'Yapay zeka yorum servisi şu anda kullanılamıyor; yerel imza taraması aktif.',
      ok: analyzerReady,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Strong Identity Assurance Card */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
        <div className="space-y-2">
          <div className="inline-flex items-center gap-2 text-xs font-semibold text-emerald-700">
            <Fingerprint className="w-4 h-4" />
            <span>Güçlendirilmiş Hesap Sahibi Doğrulaması</span>
          </div>
          <h2 className="text-base font-semibold text-slate-900">
            {user.displayName || user.email || 'Doğrulanmış Hesap'}
          </h2>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-slate-600">
            <span>
              Sağlayıcı: <strong className="text-slate-900">{providerLabels || 'Firebase'}</strong>
            </span>
            <span className="font-mono">
              UID: {user.uid.slice(0, 8)}…{user.uid.slice(-4)}
            </span>
            <span>
              Son giriş: <strong className="font-mono text-slate-800">{formatDate(user.metadata.lastSignInTime)}</strong>
            </span>
            {lastReverifiedAt && (
              <span className="text-emerald-700 font-medium">
                Yeniden doğrulandı: {formatDate(lastReverifiedAt)}
              </span>
            )}
          </div>
        </div>

        <button
          type="button"
          onClick={onVerifyIdentity}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap shrink-0"
        >
          <Fingerprint className="w-4 h-4" />
          Kimliği Şimdi Doğrula
        </button>
      </section>

      {/* Active Permission Checks */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Aktif İzin ve Bağlantı Doğrulaması</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              İzin bir kez onaylandığında hesabınıza kaydedilir; Google güvenlik sınırı nedeniyle yalnızca belirteç süresi dolduğunda hızlı yenileme yapılır.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshPermissions}
            disabled={isRefreshing}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
          >
            {isRefreshing ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <KeyRound className="w-3.5 h-3.5" />
            )}
            Gmail İznini Yenile
          </button>
        </div>

        <ul className="divide-y divide-slate-200">
          {checks.map((item) => (
            <li key={item.title} className="px-6 py-4 flex items-start justify-between gap-4">
              <div>
                <p className="text-sm font-medium text-slate-900">{item.title}</p>
                <p className="text-xs text-slate-600 mt-0.5 leading-relaxed">{item.detail}</p>
              </div>
              <div
                className={`inline-flex items-center gap-1.5 text-xs font-semibold shrink-0 ${
                  item.ok ? 'text-emerald-700' : 'text-amber-700'
                }`}
              >
                {item.ok ? (
                  <CheckCircle2 className="w-4 h-4" />
                ) : (
                  <AlertTriangle className="w-4 h-4" />
                )}
                <span>{item.ok ? 'Etkin' : 'İzin Gerekli'}</span>
              </div>
            </li>
          ))}
        </ul>
      </section>

      {/* Direct Firebase & OAuth Project Rename Links */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Firebase Proje ve OAuth İsim Ayarları
          </h3>
          <p className="text-xs text-slate-600 mt-1">
            Görünen proje adını veya Google izin ekranında çıkan uygulama adını doğrudan konsoldan değiştirebilirsiniz (Proje Kimliği: <span className="font-mono">{projectId}</span> sabit kalır).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <a
            href={firebaseSettingsUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-800 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200 transition-colors whitespace-nowrap"
          >
            Firebase Ayarları
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
          <a
            href={oauthConsentUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-800 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200 transition-colors whitespace-nowrap"
          >
            OAuth Marka Adı
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </section>

      {/* Audit Logs */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">
            Değiştirilemez Güvenlik Denetim Kayıtları ({logs.length})
          </h2>
        </div>

        {logs.length === 0 ? (
          <div className="px-6 py-12 text-center text-xs text-slate-500">
            Henüz kayıtlı denetim olayı bulunmuyor.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-600">
                  <th className="py-3 px-5">Olay</th>
                  <th className="py-3 px-4">Açıklama</th>
                  <th className="py-3 px-4 text-right whitespace-nowrap">Tarama / Tehdit</th>
                  <th className="py-3 px-5 text-right whitespace-nowrap">Zaman</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {logs.map((log, idx) => (
                  <tr key={log.id || `${log.eventType}-${idx}`} className="hover:bg-slate-50">
                    <td className="py-3 px-5 font-medium text-slate-900 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        {log.severity === 'critical' ? (
                          <ShieldAlert className="w-3.5 h-3.5 text-red-600" />
                        ) : log.severity === 'warning' ? (
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                        ) : (
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                        )}
                        {log.title}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-600 max-w-md">{log.details}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                      {log.scannedCount} / {log.threatCount}
                    </td>
                    <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {formatDate(log.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

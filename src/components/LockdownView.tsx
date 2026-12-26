import { Lock, ShieldCheck, Unlock } from 'lucide-react';
import type { SecurityConfig } from '../types';

interface LockdownViewProps {
  config: SecurityConfig;
  saving: boolean;
  onToggleShield: (
    field:
      | 'autoScanAttachments'
      | 'phishingShield'
      | 'linkInspector'
      | 'blockDangerousExtensions'
      | 'autoQuarantineLabel'
      | 'doubleConfirmDelete'
      | 'strictIdentityCheck',
    nextVal: boolean
  ) => void;
  onLockAll: () => void;
  onRequestUnlock: () => void;
}

const SHIELDS: {
  key:
    | 'autoScanAttachments'
    | 'phishingShield'
    | 'linkInspector'
    | 'blockDangerousExtensions'
    | 'autoQuarantineLabel'
    | 'doubleConfirmDelete'
    | 'strictIdentityCheck';
  title: string;
  description: string;
}[] = [
  {
    key: 'autoScanAttachments',
    title: 'Otomatik Ek Dosya Taraması',
    description: 'Her Gmail taramasında ekli belgelerin, sıkıştırılmış arşivlerin ve dosya meta verilerinin incelenmesini zorunlu kılar.',
  },
  {
    key: 'phishingShield',
    title: 'Kimlik Avı ve Taklit Kalkanı',
    description: 'Türkçe ve İngilizce aciliyet ifadelerini, gönderici-yanıt adresi uyuşmazlıklarını ve SPF/DKIM/DMARC hatalarını yakalar.',
  },
  {
    key: 'linkInspector',
    title: 'Şüpheli Bağlantı Denetimi',
    description: 'Doğrudan IP adresi, Punycode taklit alan adları, kısaltılmış URL’ler ve riskli uzantıları işaretler.',
  },
  {
    key: 'blockDangerousExtensions',
    title: 'Tehlikeli Uzantı Engelleme',
    description: '.exe, .ps1, .bat, .docm, .xlsm ve çift uzantılı (ör. fatura.pdf.exe) dosyaları kritik tehdit olarak sınıflandırır.',
  },
  {
    key: 'autoQuarantineLabel',
    title: 'Karantina Etiket Koruması',
    description: 'Riskli iletilerin gelen kutusundan ayrılıp KalkanPosta_Karantina etiketiyle izole edilmesini hazır tutar.',
  },
  {
    key: 'doubleConfirmDelete',
    title: 'Silme Öncesi Çift Onay Kilidi',
    description: 'Hiçbir Gmail iletisinin açık onayınız ve özet listesi olmadan çöp kutusuna taşınmamasını garanti eder.',
  },
  {
    key: 'strictIdentityCheck',
    title: 'Sıkı Kimlik Doğrulama Kalkanı',
    description: 'Güvenlik kilidini açma, otomatik silme iznini etkinleştirme ve toplu silme öncesinde yeniden Google/Şifre doğrulaması ister.',
  },
];

function formatDate(iso: string): string {
  if (!iso) return '';
  try {
    return new Intl.DateTimeFormat('tr-TR', {
      day: '2-digit',
      month: 'long',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function LockdownView({
  config,
  saving,
  onToggleShield,
  onLockAll,
  onRequestUnlock,
}: LockdownViewProps) {
  const activeCount = SHIELDS.filter((s) => config[s.key]).length;

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Master lock panel */}
      <section
        className={`rounded-xl border p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-5 ${
          config.isLocked
            ? 'bg-emerald-50/75 border-emerald-200'
            : 'bg-white border-slate-200'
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
                ? 'Güvenlik sistemleri tam kilitli'
                : 'Güvenlik kilidi devre dışı'}
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              {config.isLocked
                ? `7 güvenlik kalkanının tamamı kilitlendi ve Firestore hesabınızda kalıcı olarak kaydedildi.${
                    config.lockedAt ? ` (${formatDate(config.lockedAt)})` : ''
                  }`
                : `${activeCount}/${SHIELDS.length} kalkan şu an açık. Tüm kalkanları maksimum düzeye getirip tek dokunuşla kilitleyebilirsiniz.`}
            </p>
          </div>
        </div>

        <div className="shrink-0">
          {config.isLocked ? (
            <button
              type="button"
              onClick={onRequestUnlock}
              disabled={saving}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
            >
              <Unlock className="w-4 h-4" />
              Kilidi Aç
            </button>
          ) : (
            <button
              type="button"
              onClick={onLockAll}
              disabled={saving}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
            >
              <Lock className="w-4 h-4" />
              {saving ? 'Kilitleniyor...' : 'Tüm Sistemleri Kilitle'}
            </button>
          )}
        </div>
      </section>

      {/* Shield policy switches */}
      <section className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200 overflow-hidden">
        <div className="px-6 py-4 bg-slate-50 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">Koruma Kalkanları</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            {config.isLocked
              ? 'Tam kilit açıkken kalkanlar değiştirilemez. Düzenleme yapmak için önce kilidi açın.'
              : 'İstediğiniz kuralları tek tek yönetebilir veya tümünü kilitle düğmesiyle hepsini sabitleyebilirsiniz.'}
          </p>
        </div>

        {SHIELDS.map((shield) => {
          const enabled = config[shield.key];
          return (
            <div
              key={shield.key}
              className="px-6 py-5 flex items-center justify-between gap-6"
            >
              <div>
                <p className="text-sm font-semibold text-slate-900">{shield.title}</p>
                <p className="text-xs text-slate-600 mt-1 leading-relaxed max-w-xl">
                  {shield.description}
                </p>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={enabled}
                aria-label={shield.title}
                disabled={config.isLocked || saving}
                onClick={() => onToggleShield(shield.key, !enabled)}
                className={`relative inline-flex h-6 w-11 shrink-0 rounded-full border-2 border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 ${
                  enabled ? 'bg-emerald-600' : 'bg-slate-300'
                } ${config.isLocked || saving ? 'opacity-65 cursor-not-allowed' : 'cursor-pointer'}`}
              >
                <span
                  aria-hidden="true"
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
                    enabled ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
          );
        })}
      </section>
    </div>
  );
}

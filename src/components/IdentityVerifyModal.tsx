import { useState } from 'react';
import type { User } from 'firebase/auth';
import { Fingerprint, Lock, ShieldCheck, X } from 'lucide-react';
import { formatFirebaseAuthError, reauthenticateIdentity } from '../lib/firebase';

interface IdentityVerifyModalProps {
  open: boolean;
  user: User;
  actionTitle: string;
  actionDescription: string;
  onCancel: () => void;
  onVerified: (result: {
    verifiedAt: string;
    accessToken?: string;
    hasGmailModify?: boolean;
  }) => Promise<void> | void;
}

export function IdentityVerifyModal({
  open,
  user,
  actionTitle,
  actionDescription,
  onCancel,
  onVerified,
}: IdentityVerifyModalProps) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const hasGoogle = user.providerData.some((p) => p.providerId === 'google.com');
  const hasPassword = user.providerData.some((p) => p.providerId === 'password');

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const result = await reauthenticateIdentity(hasGoogle ? undefined : password);
      setPassword('');
      await onVerified(result);
    } catch (err) {
      setError(formatFirebaseAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="identity-verify-title"
    >
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-2xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 bg-slate-900 text-white flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Fingerprint className="w-5 h-5 text-emerald-400 shrink-0" />
            <h2 id="identity-verify-title" className="text-sm font-semibold">
              Hesap Sahibi Kimlik Doğrulaması
            </h2>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            aria-label="Kapat"
            className="text-slate-400 hover:text-white cursor-pointer disabled:opacity-50"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleConfirm} className="p-6 space-y-4">
          <div>
            <p className="text-sm font-semibold text-slate-900">{actionTitle}</p>
            <p className="text-xs text-slate-600 mt-1 leading-relaxed">{actionDescription}</p>
          </div>

          <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg text-xs space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500">Doğrulanacak hesap</span>
              <span className="font-medium text-slate-900 truncate">{user.email}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500">Sağlayıcı</span>
              <span className="font-mono text-slate-700">
                {hasGoogle ? 'Google Hesabı' : hasPassword ? 'E-posta / Şifre' : 'Firebase'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500">E-posta doğrulaması</span>
              <span className={user.emailVerified ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                {user.emailVerified ? 'Doğrulandı' : 'Bekliyor'}
              </span>
            </div>
          </div>

          {!hasGoogle && hasPassword && (
            <div>
              <label
                htmlFor="reauth-password"
                className="block text-xs font-medium text-slate-700 mb-1.5"
              >
                Mevcut Hesap Şifreniz
              </label>
              <input
                id="reauth-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Şifrenizi girin"
                autoComplete="current-password"
                className="w-full px-3.5 py-2.5 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
              />
            </div>
          )}

          {hasGoogle && (
            <p className="text-xs text-slate-600 leading-relaxed flex items-start gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
              <span>
                Devam ettiğinizde Google penceresi açılarak bu işlemin gerçekten{' '}
                <strong className="text-slate-900">{user.email}</strong> sahibi tarafından
                yapıldığı kriptografik olarak doğrulanır.
              </span>
            </p>
          )}

          {error && (
            <div
              role="alert"
              className="px-3.5 py-2.5 text-xs text-red-800 bg-red-50 border border-red-200 rounded-lg"
            >
              {error}
            </div>
          )}

          <div className="pt-2 flex items-center justify-end gap-2.5">
            <button
              type="button"
              onClick={onCancel}
              disabled={busy}
              className="px-4 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer disabled:opacity-50"
            >
              Vazgeç
            </button>
            <button
              type="submit"
              disabled={busy || (!hasGoogle && hasPassword && !password)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer disabled:opacity-50"
            >
              <Lock className="w-3.5 h-3.5" />
              {busy ? 'Doğrulanıyor...' : hasGoogle ? 'Google ile Doğrula' : 'Kimliği Doğrula'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

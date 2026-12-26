import { useState } from 'react';
import { FileSearch, Lock, MailCheck, ShieldCheck, Trash2 } from 'lucide-react';

interface SignedOutLandingProps {
  onGoogleSignIn: () => void;
  onEmailSignIn: (email: string, password: string) => Promise<void>;
  onEmailRegister: (displayName: string, email: string, password: string) => Promise<void>;
  onPasswordReset: (email: string) => Promise<void>;
  isSigningIn: boolean;
  notice: string | null;
  successNotice: string | null;
}

const HERO_IMAGE = '/src/assets/images/security_vault_hero_1798225410178.jpg';

export function SignedOutLanding({
  onGoogleSignIn,
  onEmailSignIn,
  onEmailRegister,
  onPasswordReset,
  isSigningIn,
  notice,
  successNotice,
}: SignedOutLandingProps) {
  const [imgFailed, setImgFailed] = useState(false);
  const [authTab, setAuthTab] = useState<'google' | 'login' | 'register'>('google');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!email.trim() || !password) {
      setFormError('Lütfen e-posta adresinizi ve şifrenizi girin.');
      return;
    }
    await onEmailSignIn(email, password);
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!displayName.trim()) {
      setFormError('Lütfen ad soyad bilginizi girin.');
      return;
    }
    if (!email.trim()) {
      setFormError('Lütfen geçerli bir e-posta adresi girin.');
      return;
    }
    if (password.length < 6) {
      setFormError('Şifre en az 6 karakter olmalıdır.');
      return;
    }
    if (password !== passwordConfirm) {
      setFormError('Şifreler birbiriyle eşleşmiyor.');
      return;
    }
    await onEmailRegister(displayName, email, password);
  };

  const handleForgotPassword = async () => {
    setFormError(null);
    if (!email.trim()) {
      setFormError('Şifre sıfırlama bağlantısı için önce e-posta adresinizi yazın.');
      return;
    }
    await onPasswordReset(email);
  };

  const combinedError = formError || notice;

  return (
    <div className="min-h-screen bg-[#F6F8FA] flex flex-col">
      <header className="h-16 bg-white border-b border-slate-200 px-6 lg:px-10 flex items-center justify-between gap-8">
        <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
          KalkanPosta
        </span>
        <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
          <a href="#koruma" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
            Koruma Katmanları
          </a>
          <a href="#izinler" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
            İzin İlkeleri
          </a>
        </nav>
        <button
          type="button"
          onClick={onGoogleSignIn}
          disabled={isSigningIn}
          className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-60"
        >
          {isSigningIn ? 'Bağlanıyor...' : 'Giriş Yap'}
        </button>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-10 lg:py-12">
        <div className="w-full max-w-6xl bg-white border border-slate-200 rounded-2xl overflow-hidden grid grid-cols-1 lg:grid-cols-12 items-stretch">
          <section className="lg:col-span-7 p-8 sm:p-11 lg:p-12 flex flex-col justify-between gap-8">
            <div>
              <p className="text-xs font-medium text-slate-500 mb-3">
                Çoklu Uygulama Koruma Merkezi · Firebase Kimlik Doğrulama
              </p>

              <h1
                className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 leading-[1.12]"
                style={{ textWrap: 'balance' }}
              >
                Gmail, Drive, Discord ve WhatsApp hesaplarınızı koruyun.
              </h1>

              <p className="mt-4 text-[15px] text-slate-600 leading-relaxed max-w-xl">
                Google veya e-posta hesabınızla giriş yapın; e-postalar, Drive dosyaları, takvim
                davetleri, Discord sunucuları ve WhatsApp/Telegram/Instagram mesaj ve linkleri tek
                merkezden bütünlük kalkanıyla taranır.
              </p>

              {/* Auth mode selector */}
              <div
                className="mt-6 inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
                role="tablist"
                aria-label="Giriş yöntemi seçimi"
              >
                {(
                  [
                    { id: 'google', label: 'Google ile Bağlan' },
                    { id: 'login', label: 'E-posta Giriş' },
                    { id: 'register', label: 'Kayıt Ol' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={authTab === tab.id}
                    onClick={() => {
                      setAuthTab(tab.id);
                      setFormError(null);
                    }}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      authTab === tab.id
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {/* Tab panels */}
              <div className="mt-5 max-w-md">
                {authTab === 'google' && (
                  <div className="space-y-3">
                    <button
                      type="button"
                      onClick={onGoogleSignIn}
                      disabled={isSigningIn}
                      className="gsi-material-button w-full sm:w-auto"
                      aria-label="Google ile Giriş Yap"
                    >
                      <svg
                        version="1.1"
                        xmlns="http://www.w3.org/2000/svg"
                        viewBox="0 0 48 48"
                        className="w-5 h-5 mr-3 shrink-0"
                        aria-hidden="true"
                      >
                        <path
                          fill="#EA4335"
                          d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                        />
                        <path
                          fill="#4285F4"
                          d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                        />
                        <path
                          fill="#FBBC05"
                          d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                        />
                        <path
                          fill="#34A853"
                          d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                        />
                      </svg>
                      <span>{isSigningIn ? 'İzinler doğrulanıyor...' : 'Google ile Giriş Yap'}</span>
                    </button>
                    <p className="text-xs text-slate-500 leading-relaxed">
                      Açılan Google izin ekranında Gmail, Drive, Takvim ve Kişiler kutucuklarını
                      işaretleyin. Erişim anahtarı yalnızca oturum süresince bellekte tutulur.
                    </p>
                  </div>
                )}

                {authTab === 'login' && (
                  <form onSubmit={handleLoginSubmit} className="space-y-3" noValidate>
                    <div>
                      <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 mb-1">
                        E-posta Adresi
                      </label>
                      <input
                        id="login-email"
                        type="email"
                        autoComplete="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="ornek@eposta.com"
                        className="w-full px-3.5 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
                      />
                    </div>
                    <div>
                      <label htmlFor="login-password" className="block text-xs font-medium text-slate-700 mb-1">
                        Şifre
                      </label>
                      <input
                        id="login-password"
                        type="password"
                        autoComplete="current-password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••"
                        className="w-full px-3.5 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
                      />
                    </div>
                    <div className="flex items-center justify-between gap-3 pt-1">
                      <button
                        type="submit"
                        disabled={isSigningIn}
                        className="px-5 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer disabled:opacity-60"
                      >
                        {isSigningIn ? 'Giriş yapılıyor...' : 'Giriş Yap'}
                      </button>
                      <button
                        type="button"
                        onClick={handleForgotPassword}
                        disabled={isSigningIn}
                        className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
                      >
                        Şifremi Unuttum
                      </button>
                    </div>
                  </form>
                )}

                {authTab === 'register' && (
                  <form onSubmit={handleRegisterSubmit} className="space-y-3" noValidate>
                    <div>
                      <label htmlFor="reg-name" className="block text-xs font-medium text-slate-700 mb-1">
                        Ad Soyad
                      </label>
                      <input
                        id="reg-name"
                        type="text"
                        autoComplete="name"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        placeholder="Adınız Soyadınız"
                        className="w-full px-3.5 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
                      />
                    </div>
                    <div>
                      <label htmlFor="reg-email" className="block text-xs font-medium text-slate-700 mb-1">
                        E-posta Adresi
                      </label>
                      <input
                        id="reg-email"
                        type="email"
                        autoComplete="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="ornek@eposta.com"
                        className="w-full px-3.5 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="reg-password" className="block text-xs font-medium text-slate-700 mb-1">
                          Şifre
                        </label>
                        <input
                          id="reg-password"
                          type="password"
                          autoComplete="new-password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="En az 6 karakter"
                          className="w-full px-3.5 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
                        />
                      </div>
                      <div>
                        <label htmlFor="reg-password-confirm" className="block text-xs font-medium text-slate-700 mb-1">
                          Şifre Tekrar
                        </label>
                        <input
                          id="reg-password-confirm"
                          type="password"
                          autoComplete="new-password"
                          value={passwordConfirm}
                          onChange={(e) => setPasswordConfirm(e.target.value)}
                          placeholder="Tekrar girin"
                          className="w-full px-3.5 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
                        />
                      </div>
                    </div>
                    <button
                      type="submit"
                      disabled={isSigningIn}
                      className="px-5 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer disabled:opacity-60"
                    >
                      {isSigningIn ? 'Hesap oluşturuluyor...' : 'Kayıt Ol'}
                    </button>
                  </form>
                )}

                {successNotice && (
                  <div
                    role="status"
                    className="mt-4 px-4 py-3 text-sm text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg"
                  >
                    {successNotice}
                  </div>
                )}

                {combinedError && (
                  <div
                    role="alert"
                    className="mt-4 px-4 py-3 text-sm text-red-800 bg-red-50 border border-red-200 rounded-lg leading-relaxed"
                  >
                    {combinedError}
                  </div>
                )}
              </div>
            </div>

            <div
              id="koruma"
              className="pt-6 border-t border-slate-200 grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-4"
            >
              <div className="flex items-start gap-3">
                <MailCheck className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Çoklu Uygulama Kalkanı</h2>
                  <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                    Gmail, Drive, Takvim ve Kişiler üzerinde RLO maskeleme, homograf ve oltalama denetimi yapılır.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <FileSearch className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">10 GB Dosya Analizi</h2>
                  <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                    .exe, betik, arşiv, PDF, Word, Excel ve tüm dosya türleri imza ve entropi kontrolünden geçer.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <Lock className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Bütünlük ve Kimlik Kilidi</h2>
                  <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                    Çok katmanlı bütünlük puanı, kilit politikası ve kritik işlemlerde yeniden kimlik doğrulama.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <Trash2 className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Virüs Kasası ve Onaylı Silme</h2>
                  <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                    Kalıcı ve silinemez Virüs Kasası; hiçbir ileti açık onayınız olmadan çöp kutusuna taşınmaz.
                  </p>
                </div>
              </div>
            </div>
          </section>

          <aside
            id="izinler"
            className="lg:col-span-5 relative bg-[#0F172A] min-h-[320px] lg:min-h-full overflow-hidden flex flex-col justify-end"
          >
            {!imgFailed ? (
              <img
                src={HERO_IMAGE}
                alt="Katmanlı koyu arduvaz koruma mimarisi"
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="absolute inset-0 w-full h-full object-cover opacity-90"
              />
            ) : (
              <div className="absolute inset-0 bg-gradient-to-br from-slate-900 via-slate-800 to-slate-950 flex items-center justify-center">
                <ShieldCheck className="w-20 h-20 text-slate-600" />
              </div>
            )}
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/95 via-slate-950/55 to-slate-950/20" />
            <div className="relative p-8 sm:p-10 text-white">
              <p className="text-xs font-medium text-slate-300 mb-2">
                En Az Yetki İlkesi · Kullanıcı Onaylı Erişim
              </p>
              <h2 className="text-xl font-semibold leading-snug tracking-tight">
                Bağlandığınızda hangi izinler istenir?
              </h2>
              <ul className="mt-4 space-y-2.5 text-sm text-slate-200">
                <li className="border-t border-white/15 pt-2.5">
                  Kimlik doğrulama: Firebase ile Google profil ve doğrulanmış{' '}
                  <span className="whitespace-nowrap">e-posta</span> adresi.
                </li>
                <li className="border-t border-white/15 pt-2.5">
                  Gmail okuma ve düzenleme: İleti/ek tarama, Virüs Kasası etiketi ekleme, onaylı çöp kutusuna taşıma.
                </li>
                <li className="border-t border-white/15 pt-2.5">
                  Drive, Takvim ve Kişiler (salt okunur): Riskli paylaşımlar, zararlı davet bağlantıları ve taklitçi gönderici kontrolü.
                </li>
                <li className="border-t border-white/15 pt-2.5">
                  Discord (isteğe bağlı OAuth) ve WhatsApp/Sohbet: Sunucu/2FA denetimi ile uçtan uca şifreli sohbetlerde yerel yedek ve link tarama.
                </li>
              </ul>
            </div>
          </aside>
        </div>
      </main>
    </div>
  );
}

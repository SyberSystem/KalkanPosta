import { initializeApp } from 'firebase/app';
import {
  createUserWithEmailAndPassword,
  EmailAuthProvider,
  getAuth,
  GoogleAuthProvider,
  linkWithPopup,
  onAuthStateChanged,
  reauthenticateWithCredential,
  reauthenticateWithPopup,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  updateProfile,
  type User,
} from 'firebase/auth';
import { doc, getDocFromServer, getFirestore } from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

// Full combined Google Workspace scopes provisioned via OAuth setup
export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.modify'] as const;
export const WORKSPACE_SCOPES = [
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/drive.readonly',
  'https://www.googleapis.com/auth/calendar.readonly',
  'https://www.googleapis.com/auth/contacts.readonly',
] as const;

const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
const configWithDb = firebaseConfig as typeof firebaseConfig & { firestoreDatabaseId?: string };
export const db = getFirestore(
  app,
  configWithDb.firestoreDatabaseId || 'ai-studio-c7deb54c-c319-4f63-b364-10328867d52e',
);

function buildGoogleProvider(options?: {
  forceConsent?: boolean;
  loginHint?: string | null;
}): GoogleAuthProvider {
  const googleProvider = new GoogleAuthProvider();
  for (const scope of WORKSPACE_SCOPES) {
    googleProvider.addScope(scope);
  }
  const params: Record<string, string> = {
    include_granted_scopes: 'true',
  };
  if (options?.forceConsent) {
    params.prompt = 'select_account consent';
  }
  if (options?.loginHint) {
    params.login_hint = options.loginHint;
  }
  googleProvider.setCustomParameters(params);
  return googleProvider;
}

// Strict in-memory caching for Google OAuth access token (never stored in localStorage/sessionStorage)
let isSigningIn = false;
let cachedAccessToken: string | null = null;
let cachedHasGmailModify = false;
let cachedTokenExpiresAt = 0;
let connectionTested = false;

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((p) => ({
          providerId: p.providerId,
          email: p.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error:', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testFirestoreConnection(): Promise<'connected' | 'offline' | 'error'> {
  if (connectionTested) return 'connected';
  connectionTested = true;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return 'connected';
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Firebase configuration offline check failed.');
      return 'offline';
    }
    return 'connected';
  }
}

export interface PermissionCheckResult {
  hasGmailModify: boolean;
  hasGmailReadonly: boolean;
  hasDriveReadonly: boolean;
  hasCalendarReadonly: boolean;
  hasContactsReadonly: boolean;
  grantedScopes: string[];
}

export async function verifyGmailTokenScopes(accessToken: string): Promise<PermissionCheckResult> {
  const empty: PermissionCheckResult = {
    hasGmailModify: false,
    hasGmailReadonly: false,
    hasDriveReadonly: false,
    hasCalendarReadonly: false,
    hasContactsReadonly: false,
    grantedScopes: [],
  };
  try {
    const res = await fetch('/api/gmail/verify-permissions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });
    if (!res.ok) {
      return empty;
    }
    const data = (await res.json()) as Partial<PermissionCheckResult>;
    const hasGmailModify = Boolean(data.hasGmailModify);
    cachedHasGmailModify = hasGmailModify;
    return {
      hasGmailModify,
      hasGmailReadonly: Boolean(data.hasGmailReadonly),
      hasDriveReadonly: Boolean(data.hasDriveReadonly),
      hasCalendarReadonly: Boolean(data.hasCalendarReadonly),
      hasContactsReadonly: Boolean(data.hasContactsReadonly),
      grantedScopes: Array.isArray(data.grantedScopes) ? data.grantedScopes : [],
    };
  } catch {
    return empty;
  }
}

export function initAuth(
  onAuthSuccess: (user: User, token: string | null, hasGmailModify: boolean) => void,
  onAuthFailure: () => void
) {
  return onAuthStateChanged(auth, (user: User | null) => {
    if (user) {
      if (!isSigningIn) {
        onAuthSuccess(user, cachedAccessToken, cachedHasGmailModify);
      }
    } else {
      cachedAccessToken = null;
      cachedHasGmailModify = false;
      cachedTokenExpiresAt = 0;
      onAuthFailure();
    }
  });
}

export function formatFirebaseAuthError(err: unknown): string {
  const code = (err as { code?: string })?.code || '';
  const msg = err instanceof Error ? err.message : '';

  if (code === 'auth/popup-closed-by-user' || msg.includes('popup-closed-by-user')) {
    return 'Google giriş penceresi kapatıldı. Devam etmek için lütfen tekrar deneyin.';
  }
  if (code === 'auth/popup-blocked') {
    return 'Tarayıcı açılır pencereyi engelledi. Lütfen açılır pencerelere izin verip tekrar deneyin.';
  }
  if (code === 'auth/operation-not-allowed') {
    return 'E-posta/Şifre girişi Firebase Konsolu’nda henüz etkinleştirilmemiş. Google ile giriş yapabilir veya Firebase Authentication ayarlarından E-posta/Şifre sağlayıcısını açabilirsiniz.';
  }
  if (code === 'auth/email-already-in-use') {
    return 'Bu e-posta adresi ile zaten bir hesap kayıtlı. Giriş Yap sekmesini kullanın.';
  }
  if (code === 'auth/invalid-credential' || code === 'auth/wrong-password' || code === 'auth/user-not-found') {
    return 'E-posta adresi veya şifre hatalı. Lütfen bilgilerinizi kontrol edin.';
  }
  if (code === 'auth/weak-password') {
    return 'Şifreniz en az 6 karakter uzunluğunda olmalıdır.';
  }
  if (code === 'auth/invalid-email') {
    return 'Lütfen geçerli bir e-posta adresi girin.';
  }
  if (code === 'auth/too-many-requests') {
    return 'Çok fazla başarısız deneme yapıldı. Lütfen kısa süre sonra tekrar deneyin.';
  }
  if (code === 'auth/credential-already-in-use') {
    return 'Bu Google hesabı zaten başka bir kullanıcı profiline bağlı. Google ile doğrudan giriş yapın.';
  }
  return msg || 'Giriş işlemi tamamlanamadı. Lütfen tekrar deneyin.';
}

export async function googleSignIn(options?: {
  forceConsent?: boolean;
}): Promise<{
  user: User;
  accessToken: string;
  permission: PermissionCheckResult;
}> {
  try {
    isSigningIn = true;
    const provider = buildGoogleProvider({
      forceConsent: options?.forceConsent ?? false,
      loginHint: auth.currentUser?.email || undefined,
    });
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Google erişim anahtarı alınamadı. Lütfen izin ekranını onaylayın.');
    }
    cachedAccessToken = credential.accessToken;
    cachedTokenExpiresAt = Date.now() + 55 * 60 * 1000;
    const permission = await verifyGmailTokenScopes(credential.accessToken);
    return { user: result.user, accessToken: cachedAccessToken, permission };
  } finally {
    isSigningIn = false;
  }
}

export async function reauthorizeGmail(options?: {
  forceConsent?: boolean;
}): Promise<{
  user: User;
  accessToken: string;
  permission: PermissionCheckResult;
}> {
  const currentUser = auth.currentUser;
  if (!currentUser) {
    return googleSignIn({ forceConsent: true });
  }

  try {
    isSigningIn = true;
    // Only force consent screen when explicitly requested (e.g. missing scope), otherwise hint account
    const provider = buildGoogleProvider({
      forceConsent: options?.forceConsent ?? false,
      loginHint: currentUser.email || undefined,
    });
    const hasGoogleProvider = currentUser.providerData.some((p) => p.providerId === 'google.com');

    const result = hasGoogleProvider
      ? await reauthenticateWithPopup(currentUser, provider)
      : await linkWithPopup(currentUser, provider);

    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Gmail erişim anahtarı alınamadı. Lütfen izin ekranını onaylayın.');
    }
    cachedAccessToken = credential.accessToken;
    cachedTokenExpiresAt = Date.now() + 55 * 60 * 1000;
    const permission = await verifyGmailTokenScopes(credential.accessToken);
    return { user: result.user, accessToken: cachedAccessToken, permission };
  } finally {
    isSigningIn = false;
  }
}

export async function reauthenticateIdentity(password?: string): Promise<{
  verifiedAt: string;
  accessToken?: string;
  hasGmailModify?: boolean;
}> {
  const currentUser = auth.currentUser;
  if (!currentUser) {
    throw new Error('Oturum bulunamadı. Lütfen yeniden giriş yapın.');
  }

  const hasGoogle = currentUser.providerData.some((p) => p.providerId === 'google.com');
  const hasPassword = currentUser.providerData.some((p) => p.providerId === 'password');

  try {
    isSigningIn = true;
    if (hasGoogle) {
      const provider = buildGoogleProvider({
        forceConsent: false,
        loginHint: currentUser.email || undefined,
      });
      const result = await reauthenticateWithPopup(currentUser, provider);
      if (result.user.uid !== currentUser.uid) {
        throw new Error('Doğrulanan hesap mevcut oturumla eşleşmiyor.');
      }
      const credential = GoogleAuthProvider.credentialFromResult(result);
      let hasGmailModify = cachedHasGmailModify;
      if (credential?.accessToken) {
        cachedAccessToken = credential.accessToken;
        cachedTokenExpiresAt = Date.now() + 55 * 60 * 1000;
        const perm = await verifyGmailTokenScopes(credential.accessToken);
        hasGmailModify = perm.hasGmailModify;
      }
      return {
        verifiedAt: new Date().toISOString(),
        accessToken: cachedAccessToken || undefined,
        hasGmailModify,
      };
    }

    if (hasPassword) {
      if (!password || !currentUser.email) {
        throw new Error('Hesabınızı doğrulamak için mevcut şifrenizi girin.');
      }
      const cred = EmailAuthProvider.credential(currentUser.email, password);
      await reauthenticateWithCredential(currentUser, cred);
      return { verifiedAt: new Date().toISOString() };
    }

    throw new Error('Bu oturum türü için yeniden kimlik doğrulama desteklenmiyor.');
  } finally {
    isSigningIn = false;
  }
}

export async function emailSignIn(email: string, password: string): Promise<User> {
  try {
    isSigningIn = true;
    const cred = await signInWithEmailAndPassword(auth, email.trim(), password);
    return cred.user;
  } finally {
    isSigningIn = false;
  }
}

export async function emailRegister(
  displayName: string,
  email: string,
  password: string
): Promise<User> {
  try {
    isSigningIn = true;
    const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
    if (displayName.trim()) {
      await updateProfile(cred.user, { displayName: displayName.trim() });
    }
    await sendEmailVerification(cred.user).catch(() => {});
    return cred.user;
  } finally {
    isSigningIn = false;
  }
}

export async function resendVerificationEmail(): Promise<void> {
  if (!auth.currentUser) return;
  await sendEmailVerification(auth.currentUser);
}

export async function requestPasswordReset(email: string): Promise<void> {
  await sendPasswordResetEmail(auth, email.trim());
}

export function getAccessToken(): string | null {
  if (cachedAccessToken && cachedTokenExpiresAt > 0 && Date.now() >= cachedTokenExpiresAt) {
    cachedAccessToken = null;
    cachedHasGmailModify = false;
    cachedTokenExpiresAt = 0;
  }
  return cachedAccessToken;
}

export function getHasGmailModify(): boolean {
  return cachedHasGmailModify;
}

export function clearAccessToken(): void {
  cachedAccessToken = null;
  cachedHasGmailModify = false;
  cachedTokenExpiresAt = 0;
}

export async function logout(): Promise<void> {
  cachedAccessToken = null;
  cachedHasGmailModify = false;
  cachedTokenExpiresAt = 0;
  await auth.signOut();
}

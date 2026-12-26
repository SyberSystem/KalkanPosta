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
  // Only force full consent dialog when explicitly requested by user action.
  // Otherwise omit prompt so Google silently remembers previously granted permissions.
  if (options?.forceConsent) {
    params.prompt = 'consent';
  }
  if (options?.loginHint) {
    params.login_hint = options.loginHint;
  }
  googleProvider.setCustomParameters(params);
  return googleProvider;
}

const SESSION_TOKEN_KEY = 'kalkanposta_oauth_session_v1';
const PERM_MEMORY_PREFIX = 'kalkanposta_perm_memory_v1_';

interface StoredSessionToken {
  uid: string;
  token: string;
  expiresAt: number;
  permission: PermissionCheckResult;
}

export interface SavedWorkspacePermissionMemory {
  hasGmailModify: boolean;
  hasDriveReadonly: boolean;
  hasCalendarReadonly: boolean;
  hasContactsReadonly: boolean;
  grantedAt: string;
}

const EMPTY_PERMISSION: PermissionCheckResult = {
  hasGmailModify: false,
  hasGmailReadonly: false,
  hasDriveReadonly: false,
  hasCalendarReadonly: false,
  hasContactsReadonly: false,
  grantedScopes: [],
};

// Short-lived Google OAuth access token cached in RAM + sessionStorage (cleared on expiry/logout/tab close).
// Non-sensitive granted scope flags are remembered per user in localStorage so we never ask twice unnecessarily.
let isSigningIn = false;
let cachedAccessToken: string | null = null;
let cachedHasGmailModify = false;
let cachedPermission: PermissionCheckResult = { ...EMPTY_PERMISSION };
let cachedTokenExpiresAt = 0;
let connectionTested = false;

function readSessionToken(): StoredSessionToken | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(SESSION_TOKEN_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredSessionToken>;
    if (
      typeof parsed.uid !== 'string' ||
      typeof parsed.token !== 'string' ||
      typeof parsed.expiresAt !== 'number' ||
      Date.now() >= parsed.expiresAt
    ) {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
      return null;
    }
    const perm = parsed.permission || EMPTY_PERMISSION;
    return {
      uid: parsed.uid,
      token: parsed.token,
      expiresAt: parsed.expiresAt,
      permission: {
        hasGmailModify: Boolean(perm.hasGmailModify),
        hasGmailReadonly: Boolean(perm.hasGmailReadonly),
        hasDriveReadonly: Boolean(perm.hasDriveReadonly),
        hasCalendarReadonly: Boolean(perm.hasCalendarReadonly),
        hasContactsReadonly: Boolean(perm.hasContactsReadonly),
        grantedScopes: Array.isArray(perm.grantedScopes) ? perm.grantedScopes : [],
      },
    };
  } catch {
    return null;
  }
}

const TOKEN_SYNC_CHANNEL = 'kalkanposta_oauth_sync_v1';
let tokenChannel: BroadcastChannel | null = null;
if (typeof window !== 'undefined' && typeof BroadcastChannel !== 'undefined') {
  try {
    tokenChannel = new BroadcastChannel(TOKEN_SYNC_CHANNEL);
    tokenChannel.onmessage = (ev: MessageEvent) => {
      const msg = ev.data as { type?: string; payload?: StoredSessionToken };
      if (msg?.type === 'token_sync' && msg.payload && msg.payload.expiresAt > Date.now()) {
        if (!auth.currentUser || msg.payload.uid === auth.currentUser.uid) {
          cachedAccessToken = msg.payload.token;
          cachedTokenExpiresAt = msg.payload.expiresAt;
          cachedPermission = msg.payload.permission;
          cachedHasGmailModify = msg.payload.permission.hasGmailModify;
          try {
            window.sessionStorage.setItem(SESSION_TOKEN_KEY, JSON.stringify(msg.payload));
          } catch {
            // Ignore
          }
        }
      } else if (msg?.type === 'token_clear') {
        cachedAccessToken = null;
        cachedHasGmailModify = false;
        cachedPermission = { ...EMPTY_PERMISSION };
        cachedTokenExpiresAt = 0;
        try {
          window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
        } catch {
          // Ignore
        }
      }
    };
  } catch {
    tokenChannel = null;
  }
}

function writeSessionToken(uid: string, token: string, expiresAt: number, permission: PermissionCheckResult): void {
  cachedAccessToken = token;
  cachedTokenExpiresAt = expiresAt;
  cachedPermission = permission;
  cachedHasGmailModify = permission.hasGmailModify;
  if (typeof window === 'undefined') return;
  const payload: StoredSessionToken = { uid, token, expiresAt, permission };
  try {
    window.sessionStorage.setItem(SESSION_TOKEN_KEY, JSON.stringify(payload));
  } catch {
    // Ignore storage quota errors
  }
  try {
    tokenChannel?.postMessage({ type: 'token_sync', payload });
  } catch {
    // Ignore
  }
  saveWorkspacePermissionMemory(uid, permission);
}

function clearSessionToken(): void {
  cachedAccessToken = null;
  cachedHasGmailModify = false;
  cachedPermission = { ...EMPTY_PERMISSION };
  cachedTokenExpiresAt = 0;
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
  } catch {
    // Ignore
  }
  try {
    tokenChannel?.postMessage({ type: 'token_clear' });
  } catch {
    // Ignore
  }
}

export function saveWorkspacePermissionMemory(uid: string, permission: PermissionCheckResult): void {
  if (typeof window === 'undefined' || !uid) return;
  if (
    !permission.hasGmailModify &&
    !permission.hasDriveReadonly &&
    !permission.hasCalendarReadonly &&
    !permission.hasContactsReadonly
  ) {
    return;
  }
  try {
    const prev = getSavedWorkspacePermissionMemory(uid);
    const merged: SavedWorkspacePermissionMemory = {
      hasGmailModify: permission.hasGmailModify || Boolean(prev?.hasGmailModify),
      hasDriveReadonly: permission.hasDriveReadonly || Boolean(prev?.hasDriveReadonly),
      hasCalendarReadonly: permission.hasCalendarReadonly || Boolean(prev?.hasCalendarReadonly),
      hasContactsReadonly: permission.hasContactsReadonly || Boolean(prev?.hasContactsReadonly),
      grantedAt: new Date().toISOString(),
    };
    window.localStorage.setItem(`${PERM_MEMORY_PREFIX}${uid}`, JSON.stringify(merged));
  } catch {
    // Ignore
  }
}

export function getSavedWorkspacePermissionMemory(uid: string): SavedWorkspacePermissionMemory | null {
  if (typeof window === 'undefined' || !uid) return null;
  try {
    const raw = window.localStorage.getItem(`${PERM_MEMORY_PREFIX}${uid}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SavedWorkspacePermissionMemory>;
    return {
      hasGmailModify: Boolean(parsed.hasGmailModify),
      hasDriveReadonly: Boolean(parsed.hasDriveReadonly),
      hasCalendarReadonly: Boolean(parsed.hasCalendarReadonly),
      hasContactsReadonly: Boolean(parsed.hasContactsReadonly),
      grantedAt: typeof parsed.grantedAt === 'string' ? parsed.grantedAt : '',
    };
  } catch {
    return null;
  }
}

export function getCachedPermissionResult(): PermissionCheckResult {
  return { ...cachedPermission };
}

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
  onAuthSuccess: (user: User, token: string | null, hasGmailModify: boolean, permission?: PermissionCheckResult) => void,
  onAuthFailure: () => void
) {
  return onAuthStateChanged(auth, (user: User | null) => {
    if (user) {
      if (!isSigningIn) {
        if (!cachedAccessToken || Date.now() >= cachedTokenExpiresAt) {
          const restored = readSessionToken();
          if (restored && restored.uid === user.uid) {
            cachedAccessToken = restored.token;
            cachedTokenExpiresAt = restored.expiresAt;
            cachedPermission = restored.permission;
            cachedHasGmailModify = restored.permission.hasGmailModify;
          } else {
            clearSessionToken();
          }
        }
        const savedMem = getSavedWorkspacePermissionMemory(user.uid);
        const effectivePerm: PermissionCheckResult = cachedAccessToken
          ? { ...cachedPermission }
          : {
              hasGmailModify: Boolean(savedMem?.hasGmailModify),
              hasGmailReadonly: Boolean(savedMem?.hasGmailModify),
              hasDriveReadonly: Boolean(savedMem?.hasDriveReadonly),
              hasCalendarReadonly: Boolean(savedMem?.hasCalendarReadonly),
              hasContactsReadonly: Boolean(savedMem?.hasContactsReadonly),
              grantedScopes: [],
            };
        onAuthSuccess(user, cachedAccessToken, cachedHasGmailModify || Boolean(savedMem?.hasGmailModify), effectivePerm);
      }
    } else {
      clearSessionToken();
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
  if (code === 'auth/unauthorized-domain' || msg.includes('unauthorized-domain')) {
    const host = typeof window !== 'undefined' ? window.location.hostname : 'mevcut alan adı';
    return `Bu alan adı (${host}) Firebase Authentication Yetkili Alan Adları listesinde ekli değil. Firebase Console → Authentication → Settings → Authorized domains bölümüne "${host}" adresini ekleyip kaydedin.`;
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
    const expiresAt = Date.now() + 55 * 60 * 1000;
    const permission = await verifyGmailTokenScopes(credential.accessToken);
    writeSessionToken(result.user.uid, credential.accessToken, expiresAt, permission);
    return { user: result.user, accessToken: credential.accessToken, permission };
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
  reusedExisting?: boolean;
}> {
  const currentUser = auth.currentUser;
  if (!currentUser) {
    return googleSignIn({ forceConsent: false });
  }

  // First check if a valid non-expired session token already exists — NEVER reopen Google popup unnecessarily!
  if (!options?.forceConsent) {
    const existing = getAccessToken();
    if (existing) {
      const existingPerm = await verifyGmailTokenScopes(existing);
      if (existingPerm.hasGmailModify) {
        saveWorkspacePermissionMemory(currentUser.uid, existingPerm);
        return {
          user: currentUser,
          accessToken: existing,
          permission: existingPerm,
          reusedExisting: true,
        };
      }
    }
  }

  try {
    isSigningIn = true;
    // Never force consent checkboxes unless explicitly requested; silently reuse Google's remembered grant.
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
    const expiresAt = Date.now() + 55 * 60 * 1000;
    const permission = await verifyGmailTokenScopes(credential.accessToken);
    writeSessionToken(result.user.uid, credential.accessToken, expiresAt, permission);
    return { user: result.user, accessToken: credential.accessToken, permission, reusedExisting: false };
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
        const expiresAt = Date.now() + 55 * 60 * 1000;
        const perm = await verifyGmailTokenScopes(credential.accessToken);
        writeSessionToken(result.user.uid, credential.accessToken, expiresAt, perm);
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
  if (!cachedAccessToken || (cachedTokenExpiresAt > 0 && Date.now() >= cachedTokenExpiresAt)) {
    const restored = readSessionToken();
    if (restored && (!auth.currentUser || restored.uid === auth.currentUser.uid)) {
      cachedAccessToken = restored.token;
      cachedTokenExpiresAt = restored.expiresAt;
      cachedPermission = restored.permission;
      cachedHasGmailModify = restored.permission.hasGmailModify;
    } else {
      clearSessionToken();
    }
  }
  return cachedAccessToken;
}

export function getHasGmailModify(): boolean {
  return cachedHasGmailModify;
}

export function clearAccessToken(): void {
  clearSessionToken();
}

export async function logout(): Promise<void> {
  clearSessionToken();
  await auth.signOut();
}

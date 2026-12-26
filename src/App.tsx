/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Archive,
  BrainCircuit,
  CheckCircle2,
  FileSearch,
  KeyRound,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  MailCheck,
  Menu,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  clearAccessToken,
  emailRegister,
  emailSignIn,
  formatFirebaseAuthError,
  getAccessToken,
  googleSignIn,
  initAuth,
  logout,
  reauthorizeGmail,
  requestPasswordReset,
  resendVerificationEmail,
  testFirestoreConnection,
} from './lib/firebase';
import {
  appendScanLog,
  buildDefaultSecurityConfig,
  deleteDocumentAnalysis,
  deleteThreatRecord,
  loadDocumentAnalyses,
  loadScanLogs,
  loadSecurityConfig,
  loadThreatRecords,
  loadVirusVaultRecords,
  saveDocumentAnalysis,
  saveSecurityConfig,
  sealVirusVaultRecord,
  updateThreatAction,
  upsertThreatRecord,
} from './lib/firestoreService';
import type {
  CalendarEventScanItem,
  DeepEmailAnalysisResult,
  DocumentAnalysisRecord,
  DocumentAnalysisResponse,
  DriveFileScanItem,
  GmailScannedMessage,
  NavSection,
  ScanLogEntry,
  SecurityConfig,
  ThreatRecord,
  TrustedContactItem,
  VaultSourceType,
  VirusVaultRecord,
  WorkspacePermissionState,
} from './types';
import { checkSendersAgainstContacts } from './utils/antiCheatShield';
import {
  clearThreatMemory,
  createEmptyThreatMemory,
  evaluateMemoryMatch,
  getThreatMemoryStats,
  loadThreatMemory,
  recordRiskyIndicator,
  recordTrustedContacts,
  saveThreatMemory,
  type ThreatMemoryStore,
} from './utils/threatMemory';
import { ErrorBoundary } from './components/ErrorBoundary';
import { SignedOutLanding } from './components/SignedOutLanding';
import { ConfirmDialog, type ConfirmDialogProps } from './components/ConfirmDialog';
import { OverviewView } from './components/OverviewView';
import { GmailScannerView } from './components/GmailScannerView';
import { WorkspaceShieldView, type UnifiedShieldTab } from './components/WorkspaceShieldView';
import { AiCouncilView } from './components/AiCouncilView';
import { DocumentAnalyzerView } from './components/DocumentAnalyzerView';
import { QuarantineView } from './components/QuarantineView';
import { LockdownView } from './components/LockdownView';
import { PermissionsView } from './components/PermissionsView';
import { VirusVaultView } from './components/VirusVaultView';
import { IdentityVerifyModal } from './components/IdentityVerifyModal';

const NAV_ITEMS: { id: NavSection; label: string; Icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Genel Bakış', Icon: LayoutDashboard },
  { id: 'workspace', label: 'Çoklu Kalkan', Icon: Layers },
  { id: 'council', label: 'AI Konseyi', Icon: BrainCircuit },
  { id: 'documents', label: 'Dosya Analizi', Icon: FileSearch },
  { id: 'quarantine', label: 'Karantina', Icon: Archive },
  { id: 'vault', label: 'Virüs Kasası', Icon: ShieldBan },
  { id: 'lockdown', label: 'Güvenlik Kilidi', Icon: Lock },
  { id: 'permissions', label: 'İzinler ve Kayıtlar', Icon: KeyRound },
];

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Genel Bakış',
  scanner: 'Çoklu Kalkan',
  workspace: 'Çoklu Kalkan',
  council: 'AI Güvenlik Konseyi',
  documents: 'Dosya Analizi',
  quarantine: 'Karantina ve Silinenler',
  vault: 'Virüs Kasası',
  lockdown: 'Güvenlik Kilidi',
  permissions: 'İzinler ve Kayıtlar',
};

type ShieldKey =
  | 'autoScanAttachments'
  | 'phishingShield'
  | 'linkInspector'
  | 'blockDangerousExtensions'
  | 'autoQuarantineLabel'
  | 'doubleConfirmDelete'
  | 'strictIdentityCheck';

function KalkanPostaApp() {
  const [isCheckingAuth, setIsCheckingAuth] = useState(true);
  const [needsAuth, setNeedsAuth] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [hasGmailModifyScope, setHasGmailModifyScope] = useState(false);
  const [isLoggingIn, setIsLoggingIn] = useState(false);
  const [isReauthorizing, setIsReauthorizing] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authSuccessNotice, setAuthSuccessNotice] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [shieldTab, setShieldTab] = useState<UnifiedShieldTab>('gmail');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const navigateToSection = (section: NavSection) => {
    if (section === 'scanner') {
      setShieldTab('gmail');
      setActiveSection('workspace');
      return;
    }
    setActiveSection(section);
  };

  const [firestoreStatus, setFirestoreStatus] = useState<'connected' | 'offline' | 'error'>('connected');
  const [analyzerReady, setAnalyzerReady] = useState(true);

  const [config, setConfig] = useState<SecurityConfig>(buildDefaultSecurityConfig('pending'));
  const [savingConfig, setSavingConfig] = useState(false);

  const [messages, setMessages] = useState<GmailScannedMessage[]>([]);
  const [scanScope, setScanScope] = useState<'inbox' | 'attachments' | 'all' | 'quarantine'>('inbox');
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastScannedAt, setLastScannedAt] = useState<string | null>(null);
  const [analyzingMessageId, setAnalyzingMessageId] = useState<string | null>(null);
  const [busyActionId, setBusyActionId] = useState<string | null>(null);

  const [threats, setThreats] = useState<ThreatRecord[]>([]);
  const [vaultRecords, setVaultRecords] = useState<VirusVaultRecord[]>([]);
  const [isScanningSpam, setIsScanningSpam] = useState(false);
  const [workspacePerms, setWorkspacePerms] = useState<WorkspacePermissionState>({
    hasGmailModify: false,
    hasGmailReadonly: false,
    hasDriveReadonly: false,
    hasCalendarReadonly: false,
    hasContactsReadonly: false,
    grantedScopes: [],
  });
  const [driveFiles, setDriveFiles] = useState<DriveFileScanItem[]>([]);
  const [calendarEvents, setCalendarEvents] = useState<CalendarEventScanItem[]>([]);
  const [contacts, setContacts] = useState<TrustedContactItem[]>([]);
  const [isScanningWorkspace, setIsScanningWorkspace] = useState(false);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);
  const [workspaceLastScannedAt, setWorkspaceLastScannedAt] = useState<string | null>(null);
  const [docHistory, setDocHistory] = useState<DocumentAnalysisRecord[]>([]);
  const [logs, setLogs] = useState<ScanLogEntry[]>([]);
  const [lastReverifiedAt, setLastReverifiedAt] = useState<string | null>(null);
  const [identityModal, setIdentityModal] = useState<{
    actionTitle: string;
    actionDescription: string;
    onConfirmed: () => Promise<void> | void;
  } | null>(null);

  const [threatMemory, setThreatMemory] = useState<ThreatMemoryStore>(() => createEmptyThreatMemory());
  const memoryStats = useMemo(() => getThreatMemoryStats(threatMemory), [threatMemory]);

  const impersonationAlerts = useMemo(
    () => checkSendersAgainstContacts(messages, contacts),
    [messages, contacts]
  );

  const [toast, setToast] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [confirmState, setConfirmState] = useState<Omit<ConfirmDialogProps, 'busy'> | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const showToast = useCallback((text: string, type: 'success' | 'error' = 'success') => {
    setToast({ text, type });
    window.setTimeout(() => {
      setToast((prev) => (prev?.text === text ? null : prev));
    }, 4500);
  }, []);

  const refreshFirestoreData = useCallback(async (uid: string) => {
    const [loadedConfig, loadedThreats, loadedDocs, loadedLogs, loadedVault] = await Promise.all([
      loadSecurityConfig(uid),
      loadThreatRecords(uid),
      loadDocumentAnalyses(uid),
      loadScanLogs(uid),
      loadVirusVaultRecords(uid).catch(() => [] as VirusVaultRecord[]),
    ]);
    setConfig(loadedConfig);
    setThreats(loadedThreats);
    setDocHistory(loadedDocs);
    setLogs(loadedLogs);
    setVaultRecords(loadedVault);
  }, []);

  const requireIdentityCheck = useCallback(
    (
      actionTitle: string,
      actionDescription: string,
      onConfirmed: () => Promise<void> | void
    ) => {
      if (config.strictIdentityCheck === false) {
        void onConfirmed();
        return;
      }
      // If user already re-verified within the last 5 minutes, proceed without re-prompting
      if (lastReverifiedAt && Date.now() - new Date(lastReverifiedAt).getTime() < 5 * 60 * 1000) {
        void onConfirmed();
        return;
      }
      setIdentityModal({ actionTitle, actionDescription, onConfirmed });
    },
    [config.strictIdentityCheck, lastReverifiedAt]
  );

  const sealMessagesIntoVault = useCallback(
    async (
      accessToken: string,
      uid: string,
      targets: GmailScannedMessage[],
      defaultSource: VaultSourceType
    ): Promise<number> => {
      if (targets.length === 0) return 0;
      const res = await fetch('/api/gmail/vault', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ messageIds: targets.map((t) => t.id) }),
      });
      if (!res.ok) return 0;
      const data = (await res.json()) as { sealed?: string[] };
      const sealedIds = new Set(data.sealed || []);
      let newlySealed = 0;

      for (const msg of targets) {
        if (!sealedIds.has(msg.id)) continue;
        const reasons = msg.deepAnalysis?.threats ?? msg.assessment.reasons;
        const lowerReasons = reasons.join(' ').toLowerCase();
        const inferredSource: VaultSourceType = msg.labelIds.includes('SPAM')
          ? 'spam'
          : /kimlik avı|oltalama|şifre|spf|dkim|dmarc|taklit/.test(lowerReasons)
          ? 'phishing'
          : /uzantı|exe|makro|çalıştırılabilir|zararlı/.test(lowerReasons)
          ? 'malware'
          : defaultSource;

        const created = await sealVirusVaultRecord(uid, {
          gmailMessageId: msg.id,
          subject: msg.subject,
          sender: msg.sender,
          receivedAt: msg.receivedAt,
          riskScore: msg.deepAnalysis?.riskScore ?? msg.assessment.riskScore,
          severity: msg.deepAnalysis?.severity ?? msg.assessment.severity,
          source: inferredSource,
          summary: msg.deepAnalysis?.summary ?? msg.assessment.summary,
          reasons: reasons.length > 0 ? reasons : ['Virüs Kasası koruması altına alındı.'],
          attachmentNames: msg.attachments.map((a) => a.filename),
        });
        if (created) newlySealed += 1;
      }

      if (newlySealed > 0) {
        await appendScanLog(uid, {
          eventType: 'vault_sealed',
          title: `${newlySealed} ileti Virüs Kasası’na mühürlendi`,
          details: 'Silinemez kalıcı koruma kaydı oluşturuldu ve KalkanPosta_VirusKasasi etiketi uygulandı.',
          severity: 'critical',
          threatCount: newlySealed,
        });
        setVaultRecords(await loadVirusVaultRecords(uid));
      }
      return newlySealed;
    },
    []
  );

  const handleUnauthorized = useCallback(() => {
    clearAccessToken();
    setToken(null);
    setScanError(
      'İzinleriniz hafızada kayıtlı. Google güvenlik gereği her 1 saatte bir oturum anahtarını yeniler; canlı tarama için "Oturumu Tazele" düğmesine basın.'
    );
  }, []);

  // Boot health + Firestore connectivity check
  useEffect(() => {
    let active = true;
    testFirestoreConnection().then((status) => {
      if (active) setFirestoreStatus(status);
    });
    fetch('/api/health')
      .then((res) => res.json())
      .then((data: { documentAnalyzerReady?: boolean }) => {
        if (active) setAnalyzerReady(Boolean(data?.documentAnalyzerReady));
      })
      .catch(() => {
        if (active) setAnalyzerReady(false);
      });
    return () => {
      active = false;
    };
  }, []);

  // Auth listener — restores short-lived session token + remembered scope flags + permanent threat memory
  useEffect(() => {
    const unsubscribe = initAuth(
      (signedInUser, accessToken, hasScope, perm) => {
        setUser(signedInUser);
        setToken(accessToken);
        setHasGmailModifyScope(hasScope);
        if (perm) {
          setWorkspacePerms(perm);
        }
        const loadedMem = loadThreatMemory(signedInUser.uid);
        setThreatMemory(loadedMem);
        if (loadedMem.snapshot.gmailMessages.length > 0) {
          setMessages((prev) => (prev.length > 0 ? prev : loadedMem.snapshot.gmailMessages));
          setLastScannedAt((prev) => prev || loadedMem.snapshot.gmailScannedAt);
        }
        if (loadedMem.snapshot.driveFiles.length > 0) {
          setDriveFiles((prev) => (prev.length > 0 ? prev : loadedMem.snapshot.driveFiles));
        }
        if (loadedMem.snapshot.calendarEvents.length > 0) {
          setCalendarEvents((prev) => (prev.length > 0 ? prev : loadedMem.snapshot.calendarEvents));
        }
        if (loadedMem.snapshot.contacts.length > 0) {
          setContacts((prev) => (prev.length > 0 ? prev : loadedMem.snapshot.contacts));
        }
        if (loadedMem.snapshot.workspaceScannedAt) {
          setWorkspaceLastScannedAt((prev) => prev || loadedMem.snapshot.workspaceScannedAt);
        }
        setNeedsAuth(false);
        setIsCheckingAuth(false);
        if (signedInUser.emailVerified) {
          refreshFirestoreData(signedInUser.uid).catch((err) => {
            console.error('Veriler yüklenemedi:', err);
            setFirestoreStatus('error');
          });
        }
      },
      () => {
        setUser(null);
        setToken(null);
        setHasGmailModifyScope(false);
        setNeedsAuth(true);
        setIsCheckingAuth(false);
      }
    );
    return unsubscribe;
  }, [refreshFirestoreData]);

  const handleGoogleLogin = async () => {
    setIsLoggingIn(true);
    setAuthNotice(null);
    setAuthSuccessNotice(null);
    try {
      const result = await googleSignIn();
      setUser(result.user);
      setToken(result.accessToken);
      setHasGmailModifyScope(result.permission.hasGmailModify);
      setWorkspacePerms(result.permission);
      setNeedsAuth(false);
      setScanError(
        result.permission.hasGmailModify
          ? null
          : 'Google girişi tamamlandı ancak Gmail izin kutucuğu işaretlenmedi. E-postalarınızı taramak için lütfen "Gmail İznini Ver" düğmesine tıklayıp Gmail kutucuğunu işaretleyin.'
      );
      if (result.user.emailVerified) {
        await refreshFirestoreData(result.user.uid);
        if (result.permission.hasGmailModify) {
          const currentCfg = await loadSecurityConfig(result.user.uid);
          if (!currentCfg.gmailPermissionGranted) {
            const updatedCfg = { ...currentCfg, gmailPermissionGranted: true };
            await saveSecurityConfig(result.user.uid, updatedCfg);
            setConfig(updatedCfg);
          }
        }
        await appendScanLog(result.user.uid, {
          eventType: 'permission_verified',
          title: result.permission.hasGmailModify
            ? 'Gmail ve Firebase izinleri doğrulandı'
            : 'Google girişi yapıldı (Gmail izni eksik)',
          details: result.permission.hasGmailModify
            ? `${result.user.email || 'Google hesabı'} için Gmail okuma ve düzenleme izni aktif.`
            : 'Gmail erişim kapsamı verilmediği için yeniden onay gerekiyor.',
          severity: result.permission.hasGmailModify ? 'success' : 'warning',
        });
        setLogs(await loadScanLogs(result.user.uid));
      }
      if (result.permission.hasGmailModify) {
        showToast('Google hesabınız bağlandı ve Gmail izinleri doğrulandı.');
      } else {
        setShieldTab('gmail');
        setActiveSection('workspace');
        showToast('Gmail izin kutucuğunu onaylamanız gerekiyor.', 'error');
      }
    } catch (err) {
      setAuthNotice(formatFirebaseAuthError(err));
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handleEmailLogin = async (email: string, password: string) => {
    setIsLoggingIn(true);
    setAuthNotice(null);
    setAuthSuccessNotice(null);
    try {
      const signedInUser = await emailSignIn(email, password);
      setUser(signedInUser);
      setToken(null);
      setHasGmailModifyScope(false);
      setNeedsAuth(false);
      if (signedInUser.emailVerified) {
        await refreshFirestoreData(signedInUser.uid);
      }
      showToast('Giriş başarılı. Gmail taraması için Google hesabınızı bağlayabilirsiniz.');
    } catch (err) {
      setAuthNotice(formatFirebaseAuthError(err));
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handleEmailRegister = async (displayName: string, email: string, password: string) => {
    setIsLoggingIn(true);
    setAuthNotice(null);
    setAuthSuccessNotice(null);
    try {
      const createdUser = await emailRegister(displayName, email, password);
      setUser(createdUser);
      setToken(null);
      setHasGmailModifyScope(false);
      setNeedsAuth(false);
      showToast('Hesabınız oluşturuldu! E-posta doğrulama bağlantısını kontrol edin.');
    } catch (err) {
      setAuthNotice(formatFirebaseAuthError(err));
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handlePasswordReset = async (email: string) => {
    setIsLoggingIn(true);
    setAuthNotice(null);
    setAuthSuccessNotice(null);
    try {
      await requestPasswordReset(email);
      setAuthSuccessNotice('Şifre sıfırlama bağlantısı e-posta adresinize gönderildi.');
    } catch (err) {
      setAuthNotice(formatFirebaseAuthError(err));
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handleReauthorizeGmail = async (forceAllScopes = false) => {
    setIsReauthorizing(true);
    setScanError(null);
    setWorkspaceError(null);
    try {
      // Only force consent dialog when explicitly requested AND user has not granted permissions before.
      // Otherwise silently reuse Google's remembered authorization without repeating consent checkboxes.
      const alreadyGrantedOnce =
        config.gmailPermissionGranted ||
        workspacePerms.hasGmailModify ||
        workspacePerms.hasDriveReadonly ||
        workspacePerms.hasCalendarReadonly ||
        workspacePerms.hasContactsReadonly;
      const needsConsentPrompt = forceAllScopes && !alreadyGrantedOnce;
      const result = await reauthorizeGmail({ forceConsent: needsConsentPrompt });
      setUser(result.user);
      setToken(result.accessToken);
      setHasGmailModifyScope(result.permission.hasGmailModify);
      setWorkspacePerms(result.permission);
      if (result.permission.hasGmailModify) {
        if (result.reusedExisting) {
          showToast('İzinleriniz zaten hafızada aktif — yeniden onay gerekmedi.');
          return;
        }
        showToast('Google uygulama izinleri doğrulandı ve hafızaya kaydedildi!');
        if (result.user.emailVerified) {
          if (!config.gmailPermissionGranted) {
            const updated = { ...config, gmailPermissionGranted: true };
            await saveSecurityConfig(result.user.uid, updated);
            setConfig(updated);
          }
          await appendScanLog(result.user.uid, {
            eventType: 'permission_verified',
            title: 'Google uygulama izinleri yenilendi',
            details: `${result.user.email || 'Google hesabı'} — Gmail: ${result.permission.hasGmailModify ? 'Açık' : 'Kapalı'}, Drive: ${result.permission.hasDriveReadonly ? 'Açık' : 'Kapalı'}, Takvim: ${result.permission.hasCalendarReadonly ? 'Açık' : 'Kapalı'}, Kişiler: ${result.permission.hasContactsReadonly ? 'Açık' : 'Kapalı'}.`,
            severity: 'success',
          });
          setLogs(await loadScanLogs(result.user.uid));
        }
      } else {
        const msg =
          'Gmail erişim kutucuğu yine işaretlenmedi. Lütfen Google izin penceresinde uygulama kutucuklarını işaretleyip onaylayın.';
        setScanError(msg);
        showToast(msg, 'error');
      }
    } catch (err) {
      const msg = formatFirebaseAuthError(err);
      setScanError(msg);
      showToast(msg, 'error');
    } finally {
      setIsReauthorizing(false);
    }
  };

  const handleScanAllWorkspaceApps = async () => {
    const accessToken = getAccessToken() || token;
    if (!accessToken || !user) {
      handleUnauthorized();
      return;
    }

    setIsScanningWorkspace(true);
    setWorkspaceError(null);
    const errors: string[] = [];

    try {
      const headers = { Authorization: `Bearer ${accessToken}` };
      const [driveRes, calRes, contactsRes] = await Promise.all([
        fetch('/api/workspace/scan-drive', { method: 'POST', headers }).catch(() => null),
        fetch('/api/workspace/scan-calendar', { method: 'POST', headers }).catch(() => null),
        fetch('/api/workspace/scan-contacts', { method: 'POST', headers }).catch(() => null),
      ]);

      let riskyTotal = 0;
      let scannedTotal = 0;

      let nextDriveSnapshot: DriveFileScanItem[] = [];
      let nextEventsSnapshot: CalendarEventScanItem[] = [];
      let nextContactsSnapshot: TrustedContactItem[] = [];

      if (driveRes) {
        const dJson = (await driveRes.json()) as {
          files?: DriveFileScanItem[];
          riskyCount?: number;
          error?: string;
        };
        if (driveRes.ok) {
          nextDriveSnapshot = dJson.files || [];
          setDriveFiles(nextDriveSnapshot);
          scannedTotal += nextDriveSnapshot.length;
          riskyTotal += dJson.riskyCount || 0;
        } else {
          errors.push(dJson.error || 'Drive taranamadı.');
        }
      }

      if (calRes) {
        const cJson = (await calRes.json()) as {
          events?: CalendarEventScanItem[];
          riskyCount?: number;
          error?: string;
        };
        if (calRes.ok) {
          nextEventsSnapshot = cJson.events || [];
          setCalendarEvents(nextEventsSnapshot);
          scannedTotal += nextEventsSnapshot.length;
          riskyTotal += cJson.riskyCount || 0;
        } else {
          errors.push(cJson.error || 'Takvim taranamadı.');
        }
      }

      if (contactsRes) {
        const pJson = (await contactsRes.json()) as {
          contacts?: TrustedContactItem[];
          error?: string;
        };
        if (contactsRes.ok) {
          nextContactsSnapshot = pJson.contacts || [];
          setContacts(nextContactsSnapshot);
        } else {
          errors.push(pJson.error || 'Kişiler okunamadı.');
        }
      }

      const scannedNow = new Date().toISOString();
      setWorkspaceLastScannedAt(scannedNow);

      // Persist Workspace scan results & trusted contacts into permanent defense memory
      setThreatMemory((prev) => {
        let next = prev;
        if (nextContactsSnapshot.length > 0) {
          next = recordTrustedContacts(next, nextContactsSnapshot);
        }
        for (const ev of nextEventsSnapshot) {
          if (ev.severity !== 'safe') {
            next = recordRiskyIndicator(next, {
              sender: ev.organizerEmail,
              text: `${ev.summary} ${ev.location || ''}`,
              severity: ev.severity,
              riskScore: ev.riskScore,
              source: 'Takvim',
              reason: ev.reasons[0],
            });
          }
        }
        next = {
          ...next,
          snapshot: {
            ...next.snapshot,
            driveFiles: nextDriveSnapshot.length > 0 ? nextDriveSnapshot : next.snapshot.driveFiles,
            calendarEvents:
              nextEventsSnapshot.length > 0 ? nextEventsSnapshot : next.snapshot.calendarEvents,
            workspaceScannedAt: scannedNow,
          },
        };
        saveThreatMemory(user.uid, next);
        return next;
      });

      if (errors.length > 0) {
        setWorkspaceError(errors[0]);
      }

      if (user.emailVerified && scannedTotal > 0) {
        await appendScanLog(user.uid, {
          eventType: 'scan_completed',
          title: 'Çoklu uygulama güvenlik taraması tamamlandı',
          details: `Drive ve Calendar üzerinde ${scannedTotal} öğe incelendi; ${riskyTotal} riskli bulgu tespit edildi.`,
          severity: riskyTotal > 0 ? 'warning' : 'success',
          scannedCount: scannedTotal,
          threatCount: riskyTotal,
        });
        setLogs(await loadScanLogs(user.uid));
      }

      if (errors.length === 0) {
        showToast(
          riskyTotal > 0
            ? `Çoklu tarama bitti: ${riskyTotal} riskli öğe bulundu.`
            : 'Tüm bağlı Google uygulamaları temiz görünüyor.'
        );
      } else {
        showToast('Bazı uygulamalar için eksik izin bulunuyor.', 'error');
      }
    } finally {
      setIsScanningWorkspace(false);
    }
  };

  const handleScanAndSealSpam = async () => {
    const accessToken = getAccessToken() || token;
    if (!accessToken || !user) {
      handleUnauthorized();
      return;
    }
    setIsScanningSpam(true);
    try {
      const res = await fetch('/api/gmail/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          query: 'spam',
          maxResults: 25,
          policy: {
            autoScanAttachments: config.autoScanAttachments,
            phishingShield: config.phishingShield,
            linkInspector: config.linkInspector,
            blockDangerousExtensions: config.blockDangerousExtensions,
          },
        }),
      });
      if (res.status === 401) {
        handleUnauthorized();
        return;
      }
      const data = (await res.json()) as { messages?: GmailScannedMessage[]; error?: string };
      if (!res.ok) throw new Error(data.error || 'Spam klasörü taranamadı.');
      const spamMsgs = data.messages || [];
      if (spamMsgs.length === 0) {
        showToast('Spam klasöründe yeni ileti bulunamadı.');
        return;
      }
      const sealedCount = await sealMessagesIntoVault(accessToken, user.uid, spamMsgs, 'spam');
      setLogs(await loadScanLogs(user.uid));
      showToast(`${sealedCount} spam iletisi Virüs Kasası’na kalıcı olarak kilitlendi.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Spam taraması başarısız.', 'error');
    } finally {
      setIsScanningSpam(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    setUser(null);
    setToken(null);
    setHasGmailModifyScope(false);
    setWorkspacePerms({
      hasGmailModify: false,
      hasGmailReadonly: false,
      hasDriveReadonly: false,
      hasCalendarReadonly: false,
      hasContactsReadonly: false,
      grantedScopes: [],
    });
    setDriveFiles([]);
    setCalendarEvents([]);
    setContacts([]);
    setWorkspaceError(null);
    setWorkspaceLastScannedAt(null);
    setMessages([]);
    setThreats([]);
    setVaultRecords([]);
    setDocHistory([]);
    setLogs([]);
    setLastScannedAt(null);
    setLastReverifiedAt(null);
    setScanError(null);
    setNeedsAuth(true);
    setActiveSection('overview');
  };

  const runGmailScan = useCallback(
    async (scopeOverride?: 'inbox' | 'attachments' | 'all' | 'quarantine') => {
      const accessToken = getAccessToken() || token;
      if (!accessToken || !user) {
        handleUnauthorized();
        return;
      }

      const targetScope = scopeOverride || scanScope;
      setIsScanning(true);
      setScanError(null);

      try {
        const res = await fetch('/api/gmail/scan', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${accessToken}`,
          },
          body: JSON.stringify({
            query: targetScope,
            maxResults: 20,
            policy: {
              autoScanAttachments: config.autoScanAttachments,
              phishingShield: config.phishingShield,
              linkInspector: config.linkInspector,
              blockDangerousExtensions: config.blockDangerousExtensions,
            },
          }),
        });

        const data = (await res.json()) as {
          messages?: GmailScannedMessage[];
          scannedAt?: string;
          error?: string;
          code?: string;
        };

        if (res.status === 401) {
          handleUnauthorized();
          return;
        }
        if (data.code === 'INSUFFICIENT_SCOPES') {
          setHasGmailModifyScope(false);
        }
        if (!res.ok) {
          throw new Error(data.error || 'Gmail taraması tamamlanamadı.');
        }

        const scannedRaw = data.messages || [];
        const scannedAtNow = data.scannedAt || new Date().toISOString();

        // Cross-reference every scanned message against permanent threat memory
        const scanned = scannedRaw.map((m) => {
          const match = evaluateMemoryMatch(threatMemory, m.sender, `${m.subject} ${m.snippet}`);
          if (!match.matched || match.trustStatus === 'trusted' || match.scoreBoost <= 0) {
            return m;
          }
          const boostedScore = Math.min(100, m.assessment.riskScore + match.scoreBoost);
          const boostedSeverity =
            match.trustStatus === 'blocked' || boostedScore >= 60
              ? ('malicious' as const)
              : boostedScore >= 28
                ? ('suspicious' as const)
                : m.assessment.severity;
          return {
            ...m,
            assessment: {
              ...m.assessment,
              riskScore: boostedScore,
              severity: boostedSeverity,
              reasons: Array.from(new Set([...match.reasons, ...m.assessment.reasons])).slice(0, 12),
            },
          };
        });

        setMessages(scanned);
        setLastScannedAt(scannedAtNow);

        // Save Gmail snapshot + newly caught risky indicators into permanent memory
        setThreatMemory((prev) => {
          let next = prev;
          for (const msg of scanned) {
            if (msg.assessment.severity !== 'safe') {
              next = recordRiskyIndicator(next, {
                sender: msg.sender,
                text: `${msg.subject} ${msg.snippet}`,
                severity: msg.assessment.severity,
                riskScore: msg.assessment.riskScore,
                source: 'Gmail',
                reason: msg.assessment.reasons[0],
              });
            }
          }
          next = {
            ...next,
            snapshot: {
              ...next.snapshot,
              gmailMessages: scanned,
              gmailScannedAt: scannedAtNow,
            },
          };
          saveThreatMemory(user.uid, next);
          return next;
        });

        const risky = scanned.filter((m) => m.assessment.severity !== 'safe');

        // Persist newly detected threats in Firestore (bounded to 10 per scan for quota safety)
        for (const msg of risky.slice(0, 10)) {
          await upsertThreatRecord(user.uid, {
            gmailMessageId: msg.id,
            subject: msg.subject,
            sender: msg.sender,
            receivedAt: msg.receivedAt,
            riskScore: msg.assessment.riskScore,
            severity: msg.assessment.severity,
            action: msg.labelIds.includes('TRASH') ? 'trashed' : 'flagged',
            summary: msg.assessment.summary,
            reasons: msg.assessment.reasons,
            attachmentNames: msg.attachments.map((a) => a.filename),
          });
        }

        await appendScanLog(user.uid, {
          eventType: 'scan_completed',
          title: 'Gmail güvenlik taraması tamamlandı',
          details: `${scanned.length} ileti incelendi; ${risky.length} şüpheli veya kritik bulgu tespit edildi.`,
          severity: risky.some((m) => m.assessment.severity === 'malicious')
            ? 'critical'
            : risky.length > 0
            ? 'warning'
            : 'success',
          scannedCount: scanned.length,
          threatCount: risky.length,
        });

        const [nextThreats, nextLogs] = await Promise.all([
          loadThreatRecords(user.uid),
          loadScanLogs(user.uid),
        ]);
        setThreats(nextThreats);
        setLogs(nextLogs);

        // Consented automatic protection: seal spam & critical threats into immutable Virüs Kasası
        let autoSealedCount = 0;
        let autoTrashedCount = 0;
        const criticalOrSpam = scanned.filter(
          (m) => m.assessment.severity === 'malicious' || m.labelIds.includes('SPAM')
        );

        if (config.autoVaultEnabled && criticalOrSpam.length > 0 && user.emailVerified) {
          autoSealedCount = await sealMessagesIntoVault(
            accessToken,
            user.uid,
            criticalOrSpam,
            'malware'
          );
          setLogs(await loadScanLogs(user.uid));
        }

        // Consented automatic trashing: ONLY runs when user explicitly ticked autoTrashEnabled checkbox
        const criticalOnly = scanned.filter((m) => m.assessment.severity === 'malicious');
        if (config.autoTrashEnabled && criticalOnly.length > 0 && user.emailVerified) {
          const trashRes = await fetch('/api/gmail/trash', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${accessToken}`,
            },
            body: JSON.stringify({ messageIds: criticalOnly.map((m) => m.id) }),
          });
          if (trashRes.ok) {
            const trashData = (await trashRes.json()) as { trashed?: string[] };
            const tIds = trashData.trashed || [];
            autoTrashedCount = tIds.length;
            if (autoTrashedCount > 0) {
              setMessages((prev) => prev.filter((m) => !tIds.includes(m.id)));
              await appendScanLog(user.uid, {
                eventType: 'trashed',
                title: `Otomatik koruma: ${autoTrashedCount} kritik ileti silindi`,
                details: 'Kullanıcı onaylı otomatik temizlik politikası gereği çöp kutusuna taşındı.',
                severity: 'critical',
                threatCount: autoTrashedCount,
              });
              setLogs(await loadScanLogs(user.uid));
            }
          }
        }

        if (autoSealedCount > 0 || autoTrashedCount > 0) {
          showToast(
            `${scanned.length} ileti tarandı. ${autoSealedCount} kayıt Virüs Kasası’na mühürlendi${
              autoTrashedCount > 0 ? `, ${autoTrashedCount} kritik ileti çöp kutusuna taşındı.` : '.'
            }`
          );
        } else {
          showToast(
            risky.length > 0
              ? `${scanned.length} ileti tarandı. ${risky.length} şüpheli ileti bulundu.`
              : `${scanned.length} ileti tarandı. Tehdit tespit edilmedi.`
          );
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Gmail taraması sırasında hata oluştu.';
        setScanError(message);
        showToast(message, 'error');
      } finally {
        setIsScanning(false);
      }
    },
    [token, user, scanScope, config, handleUnauthorized, sealMessagesIntoVault, showToast]
  );

  const handleDeepAnalyze = async (message: GmailScannedMessage) => {
    const accessToken = getAccessToken() || token;
    if (!accessToken || !user) {
      handleUnauthorized();
      return;
    }

    setAnalyzingMessageId(message.id);
    try {
      const res = await fetch('/api/gmail/deep-analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ messageId: message.id }),
      });
      const json = (await res.json()) as {
        deepAnalysis?: DeepEmailAnalysisResult;
        error?: string;
      };
      if (res.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!res.ok || !json.deepAnalysis) {
        throw new Error(json.error || 'Derin analiz başarısız oldu.');
      }

      const da = json.deepAnalysis;
      setMessages((prev) =>
        prev.map((m) => (m.id === message.id ? { ...m, deepAnalysis: da } : m))
      );

      if (da.severity !== 'safe') {
        await upsertThreatRecord(user.uid, {
          gmailMessageId: message.id,
          subject: message.subject,
          sender: message.sender,
          receivedAt: message.receivedAt,
          riskScore: da.riskScore,
          severity: da.severity,
          action: message.quarantineState || 'flagged',
          summary: da.summary,
          reasons: da.threats,
          attachmentNames: message.attachments.map((a) => a.filename),
        });
      }

      await appendScanLog(user.uid, {
        eventType: 'deep_analysis',
        title: 'İleti derin analizden geçirildi',
        details: `"${message.subject}" — Risk ${da.riskScore}/100: ${da.verdict}`,
        severity: da.severity === 'malicious' ? 'critical' : da.severity === 'suspicious' ? 'warning' : 'success',
        scannedCount: 1,
        threatCount: da.severity === 'safe' ? 0 : 1,
      });

      const [nextThreats, nextLogs] = await Promise.all([
        loadThreatRecords(user.uid),
        loadScanLogs(user.uid),
      ]);
      setThreats(nextThreats);
      setLogs(nextLogs);
      showToast('Derin analiz tamamlandı.');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Derin analiz başarısız.', 'error');
    } finally {
      setAnalyzingMessageId(null);
    }
  };

  const requestQuarantine = (message: GmailScannedMessage) => {
    setConfirmState({
      open: true,
      title: 'İletiyi karantinaya al?',
      description:
        'Bu ileti Gmail gelen kutunuzdan kaldırılacak ve "KalkanPosta_Karantina" etiketi altına taşınacaktır. Dilediğiniz zaman geri yükleyebilirsiniz.',
      items: [`${message.subject} — ${message.sender}`],
      confirmLabel: 'Karantinaya Al',
      variant: 'warning',
      onCancel: () => setConfirmState(null),
      onConfirm: async () => {
        const accessToken = getAccessToken() || token;
        if (!accessToken || !user) {
          setConfirmState(null);
          handleUnauthorized();
          return;
        }
        setConfirmBusy(true);
        setBusyActionId(message.id);
        try {
          const res = await fetch('/api/gmail/quarantine', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${accessToken}`,
            },
            body: JSON.stringify({ messageId: message.id }),
          });
          const data = (await res.json()) as { error?: string };
          if (res.status === 401) {
            handleUnauthorized();
            return;
          }
          if (!res.ok) throw new Error(data.error || 'Karantina işlemi başarısız.');

          setMessages((prev) =>
            prev.map((m) => (m.id === message.id ? { ...m, quarantineState: 'quarantined' } : m))
          );

          await upsertThreatRecord(user.uid, {
            gmailMessageId: message.id,
            subject: message.subject,
            sender: message.sender,
            receivedAt: message.receivedAt,
            riskScore: message.deepAnalysis?.riskScore ?? message.assessment.riskScore,
            severity: message.deepAnalysis?.severity ?? message.assessment.severity,
            action: 'quarantined',
            summary: message.deepAnalysis?.summary ?? message.assessment.summary,
            reasons: message.deepAnalysis?.threats ?? message.assessment.reasons,
            attachmentNames: message.attachments.map((a) => a.filename),
          });

          await appendScanLog(user.uid, {
            eventType: 'quarantined',
            title: 'İleti karantinaya alındı',
            details: `"${message.subject}" gelen kutusundan ayrıldı ve karantina etiketi uygulandı.`,
            severity: 'warning',
            threatCount: 1,
          });

          const [nextThreats, nextLogs] = await Promise.all([
            loadThreatRecords(user.uid),
            loadScanLogs(user.uid),
          ]);
          setThreats(nextThreats);
          setLogs(nextLogs);
          showToast('İleti karantinaya alındı.');
        } catch (err) {
          showToast(err instanceof Error ? err.message : 'Karantina işlemi başarısız.', 'error');
        } finally {
          setConfirmBusy(false);
          setBusyActionId(null);
          setConfirmState(null);
        }
      },
    });
  };

  const openTrashConfirm = (targets: GmailScannedMessage[]) => {
    setConfirmState({
      open: true,
      title:
        targets.length === 1
          ? 'İleti Gmail çöp kutusuna taşınsın mı?'
          : `${targets.length} ileti Gmail çöp kutusuna taşınsın mı?`,
      description:
        'Seçili iletiler Gmail hesabınızda Çöp Kutusu’na taşınacaktır. Onayladığınızda işlem hemen uygulanır; gerekirse Karantina ekranından geri yükleyebilirsiniz.',
      items: targets.map((t) => `${t.subject} — ${t.sender}`),
      confirmLabel: targets.length === 1 ? 'Onayla ve Sil' : `${targets.length} İletiyi Sil`,
      variant: 'danger',
      onCancel: () => setConfirmState(null),
      onConfirm: async () => {
        const accessToken = getAccessToken() || token;
        if (!accessToken || !user) {
          setConfirmState(null);
          handleUnauthorized();
          return;
        }
        setConfirmBusy(true);
        try {
          const res = await fetch('/api/gmail/trash', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${accessToken}`,
            },
            body: JSON.stringify({ messageIds: targets.map((t) => t.id) }),
          });
          const data = (await res.json()) as {
            trashed?: string[];
            failed?: { id: string; error: string }[];
            error?: string;
          };
          if (res.status === 401) {
            handleUnauthorized();
            return;
          }
          if (!res.ok) throw new Error(data.error || 'Silme işlemi başarısız.');

          const trashedIds = data.trashed || [];
          setMessages((prev) => prev.filter((m) => !trashedIds.includes(m.id)));

          for (const msg of targets.filter((t) => trashedIds.includes(t.id))) {
            await upsertThreatRecord(user.uid, {
              gmailMessageId: msg.id,
              subject: msg.subject,
              sender: msg.sender,
              receivedAt: msg.receivedAt,
              riskScore: msg.deepAnalysis?.riskScore ?? msg.assessment.riskScore,
              severity: msg.deepAnalysis?.severity ?? msg.assessment.severity,
              action: 'trashed',
              summary: msg.deepAnalysis?.summary ?? msg.assessment.summary,
              reasons: msg.deepAnalysis?.threats ?? msg.assessment.reasons,
              attachmentNames: msg.attachments.map((a) => a.filename),
            });
          }

          await appendScanLog(user.uid, {
            eventType: 'trashed',
            title: `${trashedIds.length} ileti çöp kutusuna taşındı`,
            details: targets
              .filter((t) => trashedIds.includes(t.id))
              .map((t) => t.subject)
              .slice(0, 3)
              .join(', '),
            severity: 'critical',
            threatCount: trashedIds.length,
          });

          const [nextThreats, nextLogs] = await Promise.all([
            loadThreatRecords(user.uid),
            loadScanLogs(user.uid),
          ]);
          setThreats(nextThreats);
          setLogs(nextLogs);

          if ((data.failed || []).length > 0) {
            showToast(
              `${trashedIds.length} ileti silindi, ${data.failed?.length} ileti taşınamadı.`,
              'error'
            );
          } else {
            showToast(`${trashedIds.length} ileti çöp kutusuna taşındı.`);
          }
        } catch (err) {
          showToast(err instanceof Error ? err.message : 'Silme işlemi başarısız.', 'error');
        } finally {
          setConfirmBusy(false);
          setConfirmState(null);
        }
      },
    });
  };

  const requestTrash = (targets: GmailScannedMessage[]) => {
    if (targets.length === 0) return;
    if (targets.length > 1) {
      requireIdentityCheck(
        `${targets.length} iletiyi toplu silme onayı`,
        'Toplu silme işlemi öncesinde hesap sahibi olduğunuzu doğrulayın.',
        () => openTrashConfirm(targets)
      );
      return;
    }
    openTrashConfirm(targets);
  };

  const requestRestore = (record: ThreatRecord) => {
    setConfirmState({
      open: true,
      title: 'İleti gelen kutusuna geri yüklensin mi?',
      description:
        'Bu ileti Gmail Çöp Kutusu veya Karantina etiketinden çıkarılıp yeniden Gelen Kutusu’na eklenecektir.',
      items: [`${record.subject} — ${record.sender}`],
      confirmLabel: 'Geri Yükle',
      variant: 'primary',
      onCancel: () => setConfirmState(null),
      onConfirm: async () => {
        const accessToken = getAccessToken() || token;
        if (!accessToken || !user) {
          setConfirmState(null);
          handleUnauthorized();
          return;
        }
        setConfirmBusy(true);
        setBusyActionId(record.gmailMessageId);
        try {
          const res = await fetch('/api/gmail/restore', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${accessToken}`,
            },
            body: JSON.stringify({ messageId: record.gmailMessageId }),
          });
          const data = (await res.json()) as { error?: string };
          if (res.status === 401) {
            handleUnauthorized();
            return;
          }
          if (!res.ok) throw new Error(data.error || 'Geri yükleme başarısız.');

          await updateThreatAction(user.uid, record.id || record.gmailMessageId, 'restored');
          await appendScanLog(user.uid, {
            eventType: 'restored',
            title: 'İleti geri yüklendi',
            details: `"${record.subject}" yeniden gelen kutusuna alındı.`,
            severity: 'info',
          });
          const [nextThreats, nextLogs] = await Promise.all([
            loadThreatRecords(user.uid),
            loadScanLogs(user.uid),
          ]);
          setThreats(nextThreats);
          setLogs(nextLogs);
          showToast('İleti gelen kutusuna geri yüklendi.');
        } catch (err) {
          showToast(err instanceof Error ? err.message : 'Geri yükleme başarısız.', 'error');
        } finally {
          setConfirmBusy(false);
          setBusyActionId(null);
          setConfirmState(null);
        }
      },
    });
  };

  const handleDeleteThreatRecord = async (record: ThreatRecord) => {
    if (!user) return;
    setBusyActionId(record.gmailMessageId);
    try {
      await deleteThreatRecord(user.uid, record.id || record.gmailMessageId);
      setThreats(await loadThreatRecords(user.uid));
      showToast('Kayıt listeden kaldırıldı.');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Kayıt silinemedi.', 'error');
    } finally {
      setBusyActionId(null);
    }
  };

  const handleDocumentSaved = async (result: DocumentAnalysisResponse) => {
    if (!user) return;
    await saveDocumentAnalysis(user.uid, result);
    await appendScanLog(user.uid, {
      eventType: 'doc_analyzed',
      title: 'Belge güvenlik analizi tamamlandı',
      details: `"${result.fileName}" — Risk ${result.securityAssessment.riskScore}/100 (${result.securityAssessment.verdict})`,
      severity:
        result.securityAssessment.riskLevel === 'malicious'
          ? 'critical'
          : result.securityAssessment.riskLevel === 'suspicious'
          ? 'warning'
          : 'success',
      scannedCount: 1,
      threatCount: result.securityAssessment.riskLevel === 'safe' ? 0 : 1,
    });
    const [nextDocs, nextLogs] = await Promise.all([
      loadDocumentAnalyses(user.uid),
      loadScanLogs(user.uid),
    ]);
    setDocHistory(nextDocs);
    setLogs(nextLogs);
    showToast('Belge analizi kaydedildi.');
  };

  const handleDeleteDocumentRecord = async (id: string) => {
    if (!user) return;
    await deleteDocumentAnalysis(user.uid, id);
    setDocHistory(await loadDocumentAnalyses(user.uid));
    showToast('Belge kaydı silindi.');
  };

  const handleToggleShield = async (field: ShieldKey, nextVal: boolean) => {
    if (!user || config.isLocked) return;
    const nextConfig: SecurityConfig = { ...config, [field]: nextVal };
    setConfig(nextConfig);
    setSavingConfig(true);
    try {
      await saveSecurityConfig(user.uid, nextConfig);
      showToast('Güvenlik kalkanı güncellendi.');
    } catch (err) {
      setConfig(config);
      showToast(err instanceof Error ? err.message : 'Ayar kaydedilemedi.', 'error');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleLockAll = async () => {
    if (!user) return;
    setSavingConfig(true);
    const lockedAt = new Date().toISOString();
    const nextConfig: SecurityConfig = {
      ownerId: user.uid,
      isLocked: true,
      autoScanAttachments: true,
      phishingShield: true,
      linkInspector: true,
      blockDangerousExtensions: true,
      autoQuarantineLabel: true,
      doubleConfirmDelete: true,
      gmailPermissionGranted: Boolean(token) || config.gmailPermissionGranted,
      autoVaultEnabled: Boolean(config.autoVaultEnabled),
      autoTrashEnabled: Boolean(config.autoTrashEnabled),
      strictIdentityCheck: true,
      lockedAt,
    };
    try {
      await saveSecurityConfig(user.uid, nextConfig);
      setConfig(nextConfig);
      await appendScanLog(user.uid, {
        eventType: 'lock_enabled',
        title: 'Tüm güvenlik sistemleri kilitlendi',
        details: '7 koruma kalkanının tamamı aktif hale getirilip Firestore üzerinde kilitlendi.',
        severity: 'success',
      });
      setLogs(await loadScanLogs(user.uid));
      showToast('Tüm güvenlik sistemleri kilitlendi ve aktif edildi.');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Kilitleme kaydedilemedi.', 'error');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleToggleAutoVault = async (nextVal: boolean) => {
    if (!user) return;
    setSavingConfig(true);
    try {
      const nextConfig: SecurityConfig = { ...config, autoVaultEnabled: nextVal };
      await saveSecurityConfig(user.uid, nextConfig);
      setConfig(nextConfig);
      showToast(
        nextVal
          ? 'Otomatik Virüs Kasası yönlendirmesi onaylandı.'
          : 'Otomatik Virüs Kasası yönlendirmesi kapatıldı.'
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Ayar kaydedilemedi.', 'error');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleToggleAutoTrash = (nextVal: boolean) => {
    if (!user) return;
    const apply = async () => {
      setSavingConfig(true);
      try {
        const nextConfig: SecurityConfig = { ...config, autoTrashEnabled: nextVal };
        await saveSecurityConfig(user.uid, nextConfig);
        setConfig(nextConfig);
        showToast(
          nextVal
            ? 'Kritik tehditlerde otomatik çöp kutusu izni etkinleştirildi.'
            : 'Otomatik çöp kutusu izni kapatıldı.'
        );
      } catch (err) {
        showToast(err instanceof Error ? err.message : 'Ayar kaydedilemedi.', 'error');
      } finally {
        setSavingConfig(false);
      }
    };

    if (nextVal) {
      requireIdentityCheck(
        'Otomatik Silme İznini Etkinleştir',
        'Kritik tehditlerin otomatik olarak çöp kutusuna taşınması iznini açmak için hesap sahibi olduğunuzu doğrulayın.',
        apply
      );
    } else {
      void apply();
    }
  };

  const requestUnlockAll = () => {
    const openConfirm = () => {
      setConfirmState({
        open: true,
        title: 'Güvenlik kilidi açılsın mı?',
        description:
          'Kilidi açtığınızda koruma kalkanlarını tek tek düzenleyebilirsiniz. İşiniz bittiğinde yeniden kilitlemeniz önerilir.',
        confirmLabel: 'Kilidi Aç',
        variant: 'warning',
        onCancel: () => setConfirmState(null),
        onConfirm: async () => {
          if (!user) return;
          setConfirmBusy(true);
          try {
            const nextConfig: SecurityConfig = { ...config, isLocked: false };
            await saveSecurityConfig(user.uid, nextConfig);
            setConfig(nextConfig);
            await appendScanLog(user.uid, {
              eventType: 'lock_disabled',
              title: 'Güvenlik kilidi açıldı',
              details: 'Kullanıcı onayıyla güvenlik politikası düzenlemeye açıldı.',
              severity: 'warning',
            });
            setLogs(await loadScanLogs(user.uid));
            showToast('Güvenlik kilidi açıldı.');
          } catch (err) {
            showToast(err instanceof Error ? err.message : 'Kilit açılamadı.', 'error');
          } finally {
            setConfirmBusy(false);
            setConfirmState(null);
          }
        },
      });
    };

    requireIdentityCheck(
      'Güvenlik Kilidini Açma Doğrulaması',
      'Güvenlik kalkanlarının kilidini açmak için hesap sahibi olduğunuzu yeniden doğrulayın.',
      openConfirm
    );
  };

  if (isCheckingAuth) {
    return (
      <div className="min-h-screen bg-[#F6F8FA] flex items-center justify-center">
        <div className="flex flex-col items-center gap-3 text-slate-600">
          <ShieldCheck className="w-8 h-8 text-blue-700 animate-pulse" />
          <p className="text-sm font-medium">Güvenlik oturumu kontrol ediliyor...</p>
        </div>
      </div>
    );
  }

  if (needsAuth || !user) {
    return (
      <SignedOutLanding
        onGoogleSignIn={handleGoogleLogin}
        onEmailSignIn={handleEmailLogin}
        onEmailRegister={handleEmailRegister}
        onPasswordReset={handlePasswordReset}
        isSigningIn={isLoggingIn}
        notice={authNotice}
        successNotice={authSuccessNotice}
      />
    );
  }

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#0F172A] text-slate-200">
      <div className="h-16 px-5 border-b border-white/10 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
          <span className="font-display text-base font-bold tracking-tight text-white whitespace-nowrap truncate">
            KalkanPosta
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Menüyü kapat"
          className="lg:hidden p-1 text-slate-400 hover:text-white cursor-pointer"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Ana gezinme">
        {NAV_ITEMS.map(({ id, label, Icon }) => {
          const isActive = activeSection === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => {
                setActiveSection(id);
                setMobileMenuOpen(false);
              }}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                isActive
                  ? 'bg-white/12 text-white'
                  : 'text-slate-300 hover:bg-white/6 hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span className="truncate flex-1 text-left">{label}</span>
              {id === 'vault' && vaultRecords.length > 0 && (
                <span className="font-mono text-[11px] text-red-300 tabular-nums">
                  {vaultRecords.length}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-white/10 space-y-3">
        <div className="px-2">
          <p className="text-xs font-medium text-white truncate">
            {user.displayName || 'Google Kullanıcısı'}
          </p>
          <p className="text-[11px] text-slate-400 truncate mt-0.5">{user.email}</p>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-200 bg-white/8 hover:bg-white/14 rounded-lg transition-colors cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" />
          Çıkış Yap
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#F6F8FA] flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile slide-over sidebar */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 h-full relative z-10">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Menüyü kapat"
            onClick={() => setMobileMenuOpen(false)}
            className="flex-1 bg-slate-950/50 cursor-pointer"
          />
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-white border-b border-slate-200 px-5 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Menüyü aç"
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded-lg cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="font-display text-lg font-semibold text-slate-900 truncate whitespace-nowrap">
              {SECTION_TITLES[activeSection]}
            </h1>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => {
                setShieldTab('gmail');
                setActiveSection('workspace');
                runGmailScan();
              }}
              disabled={isScanning}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
            >
              <RefreshCw className={`w-4 h-4 ${isScanning ? 'animate-spin' : ''}`} />
              <span>{isScanning ? 'Taranıyor...' : 'Hızlı Tarama'}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-8 max-w-[1320px] w-full mx-auto">
          {!user.emailVerified && (
            <div
              role="status"
              className="mb-5 px-5 py-3.5 bg-amber-50 border border-amber-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-sm text-amber-950"
            >
              <span>
                E-posta adresiniz henüz doğrulanmadı. Ayarlarınızı bulutta saklamak için gelen
                kutunuzdaki doğrulama bağlantısına tıklayın.
              </span>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await resendVerificationEmail();
                    showToast('Doğrulama e-postası yeniden gönderildi.');
                  } catch {
                    showToast('Doğrulama e-postası gönderilemedi.', 'error');
                  }
                }}
                className="px-3 py-1.5 text-xs font-semibold text-amber-900 bg-white border border-amber-300 rounded-lg hover:bg-amber-100 whitespace-nowrap shrink-0 cursor-pointer"
              >
                Tekrar Gönder
              </button>
            </div>
          )}

          {activeSection === 'overview' && (
            <OverviewView
              config={config}
              messages={messages}
              lastScannedAt={lastScannedAt}
              threats={threats}
              docHistory={docHistory}
              logs={logs}
              isScanning={isScanning}
              onNavigate={navigateToSection}
              onRunScan={() => {
                setShieldTab('gmail');
                setActiveSection('workspace');
                runGmailScan();
              }}
            />
          )}

          {(activeSection === 'workspace' || activeSection === 'scanner') && (
            <WorkspaceShieldView
              config={config}
              emailVerified={user.emailVerified}
              firestoreConnected={firestoreStatus === 'connected'}
              permissions={{
                ...workspacePerms,
                hasGmailModify: hasGmailModifyScope,
              }}
              hasToken={Boolean(token)}
              gmailCount={messages.length}
              gmailRiskyCount={
                messages.filter((m) => m.assessment.severity !== 'safe').length
              }
              activeTab={activeSection === 'scanner' ? 'gmail' : shieldTab}
              onTabChange={(nextTab) => {
                setShieldTab(nextTab);
                if (activeSection === 'scanner') {
                  setActiveSection('workspace');
                }
              }}
              gmailSlot={
                <GmailScannerView
                  messages={messages}
                  isScanning={isScanning}
                  scanError={scanError}
                  lastScannedAt={lastScannedAt}
                  scanScope={scanScope}
                  analyzingMessageId={analyzingMessageId}
                  busyActionId={busyActionId}
                  hasGmailPermission={
                    (Boolean(token) && hasGmailModifyScope) ||
                    config.gmailPermissionGranted ||
                    workspacePerms.hasGmailModify
                  }
                  isReauthorizing={isReauthorizing}
                  onReauthorizeGmail={() => handleReauthorizeGmail(false)}
                  onScopeChange={(scope) => {
                    setScanScope(scope);
                    runGmailScan(scope);
                  }}
                  onScan={() => runGmailScan()}
                  onDeepAnalyze={handleDeepAnalyze}
                  onRequestQuarantine={requestQuarantine}
                  onRequestTrash={requestTrash}
                />
              }
              driveFiles={driveFiles}
              calendarEvents={calendarEvents}
              contacts={contacts}
              impersonationAlerts={impersonationAlerts}
              isScanning={isScanningWorkspace}
              scanError={workspaceError}
              lastScannedAt={workspaceLastScannedAt}
              isReauthorizing={isReauthorizing}
              onScanAllApps={handleScanAllWorkspaceApps}
              onReauthorizeAllApps={() => handleReauthorizeGmail(false)}
            />
          )}

          {activeSection === 'council' && (
            <AiCouncilView
              onVerdictRecorded={(v) => {
                if (!user) return;
                setThreatMemory((prev) => {
                  const next = recordRiskyIndicator(prev, {
                    sender: v.sender,
                    text: v.content,
                    severity: v.severity,
                    riskScore: v.riskScore,
                    source: `AI Konseyi (${v.sourceType})`,
                    reason: v.reason,
                  });
                  saveThreatMemory(user.uid, next);
                  return next;
                });
              }}
            />
          )}

          {activeSection === 'documents' && (
            <DocumentAnalyzerView
              history={docHistory}
              onAnalysisSaved={handleDocumentSaved}
              onDeleteHistoryItem={handleDeleteDocumentRecord}
            />
          )}

          {activeSection === 'quarantine' && (
            <QuarantineView
              threats={threats}
              busyId={busyActionId}
              onRequestRestore={requestRestore}
              onDeleteRecord={handleDeleteThreatRecord}
            />
          )}

          {activeSection === 'vault' && (
            <VirusVaultView
              records={vaultRecords}
              config={config}
              isScanningSpam={isScanningSpam}
              hasGmailPermission={
                (Boolean(token) && hasGmailModifyScope) ||
                config.gmailPermissionGranted ||
                workspacePerms.hasGmailModify
              }
              savingConsent={savingConfig}
              onScanAndSealSpam={handleScanAndSealSpam}
              onToggleAutoVault={handleToggleAutoVault}
              onToggleAutoTrash={handleToggleAutoTrash}
              onReauthorizeGmail={() => handleReauthorizeGmail(false)}
            />
          )}

          {activeSection === 'lockdown' && (
            <LockdownView
              config={config}
              saving={savingConfig}
              onToggleShield={handleToggleShield}
              onLockAll={handleLockAll}
              onRequestUnlock={requestUnlockAll}
            />
          )}

          {activeSection === 'permissions' && (
            <PermissionsView
              user={user}
              hasGmailToken={Boolean(token)}
              hasGmailModifyScope={hasGmailModifyScope}
              hasDriveReadonly={workspacePerms.hasDriveReadonly}
              hasCalendarReadonly={workspacePerms.hasCalendarReadonly}
              hasContactsReadonly={workspacePerms.hasContactsReadonly}
              firestoreStatus={firestoreStatus}
              analyzerReady={analyzerReady}
              logs={logs}
              lastReverifiedAt={lastReverifiedAt}
              onRefreshPermissions={() => handleReauthorizeGmail(false)}
              onVerifyIdentity={() =>
                setIdentityModal({
                  actionTitle: 'Manuel Kimlik Doğrulama',
                  actionDescription:
                    'Mevcut oturumun gerçekten size ait olduğunu şimdi yeniden doğrulayabilirsiniz.',
                  onConfirmed: () => {
                    showToast('Kimliğiniz başarıyla doğrulandı.');
                  },
                })
              }
              isRefreshing={isReauthorizing}
              memoryStats={memoryStats}
              onClearMemory={() => {
                const fresh = clearThreatMemory(user.uid);
                setThreatMemory(fresh);
                showToast('Kalıcı tehdit hafızası sıfırlandı.');
              }}
            />
          )}
        </main>
      </div>

      {/* Toast notification */}
      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 px-4 py-3 rounded-lg border text-sm font-medium shadow-lg flex items-center gap-2.5 max-w-sm ${
            toast.type === 'error'
              ? 'bg-red-50 border-red-200 text-red-900'
              : 'bg-slate-900 border-slate-800 text-white'
          }`}
        >
          {toast.type === 'success' && <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />}
          <span>{toast.text}</span>
        </div>
      )}

      {/* Confirmation dialog */}
      {confirmState && <ConfirmDialog {...confirmState} busy={confirmBusy} />}

      {/* Strict identity re-authentication modal */}
      {identityModal && (
        <IdentityVerifyModal
          open
          user={user}
          actionTitle={identityModal.actionTitle}
          actionDescription={identityModal.actionDescription}
          onCancel={() => setIdentityModal(null)}
          onVerified={async (res) => {
            setLastReverifiedAt(res.verifiedAt);
            if (res.accessToken) {
              setToken(res.accessToken);
            }
            if (typeof res.hasGmailModify === 'boolean') {
              setHasGmailModifyScope(res.hasGmailModify);
            }
            if (user.emailVerified) {
              await appendScanLog(user.uid, {
                eventType: 'identity_verified',
                title: 'Hesap sahibi yeniden doğrulandı',
                details: `${user.email || 'Hesap'} için "${identityModal.actionTitle}" öncesinde kimlik teyit edildi.`,
                severity: 'success',
              }).catch(() => {});
              setLogs(await loadScanLogs(user.uid).catch(() => logs));
            }
            const nextAction = identityModal.onConfirmed;
            setIdentityModal(null);
            await nextAction();
          }}
        />
      )}
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <KalkanPostaApp />
    </ErrorBoundary>
  );
}

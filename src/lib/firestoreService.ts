import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from './firebase';
import { sanitizeFirestoreId, truncateText } from '../utils/threatEngine';
import type {
  DocumentAnalysisRecord,
  DocumentAnalysisResponse,
  ScanEventType,
  ScanLogEntry,
  SecurityConfig,
  ThreatActionState,
  ThreatRecord,
  LogSeverity,
  VaultSourceType,
  VirusVaultRecord,
} from '../types';

export function buildDefaultSecurityConfig(ownerId: string): SecurityConfig {
  return {
    ownerId,
    isLocked: false,
    autoScanAttachments: true,
    phishingShield: true,
    linkInspector: true,
    blockDangerousExtensions: true,
    autoQuarantineLabel: true,
    doubleConfirmDelete: true,
    gmailPermissionGranted: false,
    autoVaultEnabled: false,
    autoTrashEnabled: false,
    strictIdentityCheck: true,
    lockedAt: '',
  };
}

export async function loadSecurityConfig(uid: string): Promise<SecurityConfig> {
  const path = `users/${uid}/securityConfig/default`;
  try {
    const snap = await getDoc(doc(db, 'users', uid, 'securityConfig', 'default'));
    if (!snap.exists()) {
      return buildDefaultSecurityConfig(uid);
    }
    const data = snap.data() as Partial<SecurityConfig>;
    return {
      ownerId: uid,
      isLocked: Boolean(data.isLocked),
      autoScanAttachments: data.autoScanAttachments !== false,
      phishingShield: data.phishingShield !== false,
      linkInspector: data.linkInspector !== false,
      blockDangerousExtensions: data.blockDangerousExtensions !== false,
      autoQuarantineLabel: data.autoQuarantineLabel !== false,
      doubleConfirmDelete: data.doubleConfirmDelete !== false,
      gmailPermissionGranted: Boolean(data.gmailPermissionGranted),
      autoVaultEnabled: Boolean(data.autoVaultEnabled),
      autoTrashEnabled: Boolean(data.autoTrashEnabled),
      strictIdentityCheck: data.strictIdentityCheck !== false,
      lockedAt: typeof data.lockedAt === 'string' ? data.lockedAt : '',
      updatedAt: data.updatedAt,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function saveSecurityConfig(uid: string, config: SecurityConfig): Promise<void> {
  const path = `users/${uid}/securityConfig/default`;
  const ref = doc(db, 'users', uid, 'securityConfig', 'default');
  const payload = {
    ownerId: uid,
    isLocked: Boolean(config.isLocked),
    autoScanAttachments: Boolean(config.autoScanAttachments),
    phishingShield: Boolean(config.phishingShield),
    linkInspector: Boolean(config.linkInspector),
    blockDangerousExtensions: Boolean(config.blockDangerousExtensions),
    autoQuarantineLabel: Boolean(config.autoQuarantineLabel),
    doubleConfirmDelete: Boolean(config.doubleConfirmDelete),
    gmailPermissionGranted: Boolean(config.gmailPermissionGranted),
    autoVaultEnabled: Boolean(config.autoVaultEnabled),
    autoTrashEnabled: Boolean(config.autoTrashEnabled),
    strictIdentityCheck: config.strictIdentityCheck !== false,
    lockedAt: truncateText(config.lockedAt || '', 64),
    updatedAt: serverTimestamp(),
  };

  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      const { ownerId: _ignored, ...updateFields } = payload;
      await updateDoc(ref, updateFields);
    } else {
      await setDoc(ref, payload);
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function loadThreatRecords(uid: string): Promise<ThreatRecord[]> {
  const path = `users/${uid}/threats`;
  try {
    const q = query(
      collection(db, 'users', uid, 'threats'),
      where('ownerId', '==', uid),
      orderBy('updatedAt', 'desc'),
      limit(50)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as ThreatRecord),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function upsertThreatRecord(
  uid: string,
  record: Omit<ThreatRecord, 'ownerId' | 'id' | 'createdAt' | 'updatedAt'>
): Promise<string> {
  const docId = sanitizeFirestoreId(record.gmailMessageId);
  const path = `users/${uid}/threats/${docId}`;
  const ref = doc(db, 'users', uid, 'threats', docId);

  const sanitizedReasons = record.reasons
    .map((r) => truncateText(String(r), 300))
    .filter(Boolean)
    .slice(0, 12);
  const sanitizedAttachments = record.attachmentNames
    .map((a) => truncateText(String(a), 200))
    .filter(Boolean)
    .slice(0, 15);
  const clampedScore = Math.min(100, Math.max(0, Math.round(record.riskScore)));

  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      await updateDoc(ref, {
        action: record.action,
        riskScore: clampedScore,
        severity: record.severity,
        summary: truncateText(record.summary, 1200),
        reasons: sanitizedReasons,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(ref, {
        ownerId: uid,
        gmailMessageId: docId,
        subject: truncateText(record.subject, 300),
        sender: truncateText(record.sender, 240),
        receivedAt: truncateText(record.receivedAt, 64),
        riskScore: clampedScore,
        severity: record.severity,
        action: record.action,
        summary: truncateText(record.summary, 1200),
        reasons: sanitizedReasons,
        attachmentNames: sanitizedAttachments,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
    return docId;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function updateThreatAction(
  uid: string,
  threatId: string,
  action: ThreatActionState
): Promise<void> {
  const safeId = sanitizeFirestoreId(threatId);
  const path = `users/${uid}/threats/${safeId}`;
  try {
    await updateDoc(doc(db, 'users', uid, 'threats', safeId), {
      action,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteThreatRecord(uid: string, threatId: string): Promise<void> {
  const safeId = sanitizeFirestoreId(threatId);
  const path = `users/${uid}/threats/${safeId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'threats', safeId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadDocumentAnalyses(uid: string): Promise<DocumentAnalysisRecord[]> {
  const path = `users/${uid}/documentAnalyses`;
  try {
    const q = query(
      collection(db, 'users', uid, 'documentAnalyses'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(30)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as DocumentAnalysisRecord),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function saveDocumentAnalysis(
  uid: string,
  result: DocumentAnalysisResponse
): Promise<string> {
  const path = `users/${uid}/documentAnalyses`;
  try {
    const docRef = await addDoc(collection(db, 'users', uid, 'documentAnalyses'), {
      ownerId: uid,
      fileName: truncateText(result.fileName, 260),
      mimeType: truncateText(result.mimeType, 160),
      fileSizeBytes: Math.min(10737418240, Math.max(0, Math.round(result.fileSizeBytes))),
      riskScore: Math.min(100, Math.max(0, Math.round(result.securityAssessment.riskScore))),
      riskLevel: result.securityAssessment.riskLevel,
      summary: truncateText(result.summary, 2000),
      verdict: truncateText(result.securityAssessment.verdict, 500),
      findings: result.securityAssessment.findings
        .map((f) => truncateText(String(f), 300))
        .filter(Boolean)
        .slice(0, 15),
      createdAt: serverTimestamp(),
    });
    return docRef.id;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function deleteDocumentAnalysis(uid: string, analysisId: string): Promise<void> {
  const safeId = sanitizeFirestoreId(analysisId);
  const path = `users/${uid}/documentAnalyses/${safeId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'documentAnalyses', safeId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadScanLogs(uid: string): Promise<ScanLogEntry[]> {
  const path = `users/${uid}/scanLogs`;
  try {
    const q = query(
      collection(db, 'users', uid, 'scanLogs'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(40)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as ScanLogEntry),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function appendScanLog(
  uid: string,
  entry: {
    eventType: ScanEventType;
    title: string;
    details: string;
    severity: LogSeverity;
    scannedCount?: number;
    threatCount?: number;
  }
): Promise<void> {
  const path = `users/${uid}/scanLogs`;
  try {
    await addDoc(collection(db, 'users', uid, 'scanLogs'), {
      ownerId: uid,
      eventType: entry.eventType,
      title: truncateText(entry.title, 180),
      details: truncateText(entry.details, 800),
      severity: entry.severity,
      scannedCount: Math.min(5000, Math.max(0, Math.round(entry.scannedCount || 0))),
      threatCount: Math.min(5000, Math.max(0, Math.round(entry.threatCount || 0))),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function loadVirusVaultRecords(uid: string): Promise<VirusVaultRecord[]> {
  const path = `users/${uid}/virusVault`;
  try {
    const q = query(
      collection(db, 'users', uid, 'virusVault'),
      where('ownerId', '==', uid),
      orderBy('createdAt', 'desc'),
      limit(100)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as VirusVaultRecord),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

// Write-once immutable seal: once stored in virusVault, rules strictly block updates & deletes.
export async function sealVirusVaultRecord(
  uid: string,
  record: Omit<VirusVaultRecord, 'ownerId' | 'id' | 'createdAt' | 'sealedAt'> & {
    source: VaultSourceType;
  }
): Promise<boolean> {
  const docId = sanitizeFirestoreId(record.gmailMessageId);
  const path = `users/${uid}/virusVault/${docId}`;
  const ref = doc(db, 'users', uid, 'virusVault', docId);
  try {
    const existing = await getDoc(ref);
    if (existing.exists()) {
      return false; // Already sealed and immutable
    }
    const sanitizedReasons = record.reasons
      .map((r) => truncateText(String(r), 300))
      .filter(Boolean)
      .slice(0, 12);
    const sanitizedAttachments = record.attachmentNames
      .map((a) => truncateText(String(a), 200))
      .filter(Boolean)
      .slice(0, 15);
    await setDoc(ref, {
      ownerId: uid,
      gmailMessageId: docId,
      subject: truncateText(record.subject, 300),
      sender: truncateText(record.sender, 240),
      receivedAt: truncateText(record.receivedAt, 64),
      riskScore: Math.min(100, Math.max(0, Math.round(record.riskScore))),
      severity: record.severity,
      source: record.source,
      summary: truncateText(record.summary, 1200),
      reasons: sanitizedReasons,
      attachmentNames: sanitizedAttachments,
      sealedAt: new Date().toISOString(),
      createdAt: serverTimestamp(),
    });
    return true;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

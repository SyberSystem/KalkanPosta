export type SeverityLevel = 'safe' | 'suspicious' | 'malicious';
export type ThreatActionState = 'flagged' | 'quarantined' | 'trashed' | 'restored';
export type LogSeverity = 'info' | 'warning' | 'critical' | 'success';
export type ScanEventType =
  | 'login'
  | 'permission_verified'
  | 'scan_completed'
  | 'deep_analysis'
  | 'quarantined'
  | 'trashed'
  | 'restored'
  | 'lock_enabled'
  | 'lock_disabled'
  | 'doc_analyzed'
  | 'vault_sealed'
  | 'identity_verified';

export type NavSection =
  | 'overview'
  | 'scanner'
  | 'workspace'
  | 'documents'
  | 'quarantine'
  | 'vault'
  | 'lockdown'
  | 'permissions';

export interface SecurityConfig {
  ownerId: string;
  isLocked: boolean;
  autoScanAttachments: boolean;
  phishingShield: boolean;
  linkInspector: boolean;
  blockDangerousExtensions: boolean;
  autoQuarantineLabel: boolean;
  doubleConfirmDelete: boolean;
  gmailPermissionGranted: boolean;
  autoVaultEnabled?: boolean;
  autoTrashEnabled?: boolean;
  strictIdentityCheck?: boolean;
  lockedAt: string;
  updatedAt?: unknown;
}

export interface ScanPolicyFlags {
  autoScanAttachments: boolean;
  phishingShield: boolean;
  linkInspector: boolean;
  blockDangerousExtensions: boolean;
}

export interface AttachmentMeta {
  attachmentId: string;
  filename: string;
  mimeType: string;
  size: number;
}

export interface ThreatAssessment {
  riskScore: number;
  severity: SeverityLevel;
  reasons: string[];
  summary: string;
  recommendedAction: 'allow' | 'quarantine' | 'trash';
  detectedUrls: string[];
  suspiciousAttachments: string[];
}

export interface GmailScannedMessage {
  id: string;
  threadId: string;
  subject: string;
  sender: string;
  replyTo: string;
  receivedAt: string;
  snippet: string;
  labelIds: string[];
  attachments: AttachmentMeta[];
  bodyPreview: string;
  authResults: string;
  assessment: ThreatAssessment;
  deepAnalysis?: DeepEmailAnalysisResult;
  quarantineState?: ThreatActionState;
}

export interface DeepEmailAnalysisResult {
  riskScore: number;
  severity: SeverityLevel;
  verdict: string;
  summary: string;
  threats: string[];
  recommendations: string[];
  analyzedAt: string;
}

export interface ThreatRecord {
  id?: string;
  ownerId: string;
  gmailMessageId: string;
  subject: string;
  sender: string;
  receivedAt: string;
  riskScore: number;
  severity: SeverityLevel;
  action: ThreatActionState;
  summary: string;
  reasons: string[];
  attachmentNames: string[];
  createdAt?: unknown;
  updatedAt?: unknown;
}

export type VaultSourceType = 'spam' | 'malware' | 'phishing' | 'manual';

export interface VirusVaultRecord {
  id?: string;
  ownerId: string;
  gmailMessageId: string;
  subject: string;
  sender: string;
  receivedAt: string;
  riskScore: number;
  severity: SeverityLevel;
  source: VaultSourceType;
  summary: string;
  reasons: string[];
  attachmentNames: string[];
  sealedAt: string;
  createdAt?: unknown;
}

export interface ExtractedDataItem {
  label: string;
  value: string;
}

export interface LocalFileForensicReport {
  fileName: string;
  extension: string;
  mimeType: string;
  fileSizeBytes: number;
  detectedType: string;
  detectedCategory: 'executable' | 'script' | 'archive' | 'document' | 'media' | 'text' | 'binary';
  sha256: string;
  hashMode: 'full' | 'sampled';
  entropy: number;
  isPackedLikely: boolean;
  extensionSpoofed: boolean;
  doubleExtension: boolean;
  dangerousExtension: boolean;
  suspiciousIndicators: string[];
  extractedUrls: string[];
  textPreview: string;
  heuristicRiskScore: number;
  heuristicRiskLevel: SeverityLevel;
  verdict: string;
  findings: string[];
  recommendations: string[];
}

export interface DocumentAnalysisResponse {
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  analysisMode?: 'inline_document' | 'forensic_metadata';
  forensicReport?: LocalFileForensicReport;
  summary: string;
  keyPoints: string[];
  extractedData: ExtractedDataItem[];
  securityAssessment: {
    riskLevel: SeverityLevel;
    riskScore: number;
    verdict: string;
    findings: string[];
    recommendations: string[];
  };
}

export interface DocumentAnalysisRecord {
  id?: string;
  ownerId: string;
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  riskScore: number;
  riskLevel: SeverityLevel;
  summary: string;
  verdict: string;
  findings: string[];
  createdAt?: unknown;
}

export interface ScanLogEntry {
  id?: string;
  ownerId: string;
  eventType: ScanEventType;
  title: string;
  details: string;
  severity: LogSeverity;
  scannedCount: number;
  threatCount: number;
  createdAt?: unknown;
}

export interface QaMessage {
  role: 'user' | 'assistant';
  text: string;
  timestamp: string;
}

export interface DriveFileScanItem {
  id: string;
  name: string;
  mimeType: string;
  size: number;
  modifiedTime: string;
  webViewLink: string;
  sharedWithAnyone: boolean;
  riskScore: number;
  severity: SeverityLevel;
  reasons: string[];
}

export interface CalendarEventScanItem {
  id: string;
  summary: string;
  organizerEmail: string;
  startTime: string;
  location: string;
  attendeeCount: number;
  htmlLink: string;
  riskScore: number;
  severity: SeverityLevel;
  reasons: string[];
}

export interface TrustedContactItem {
  resourceName: string;
  displayName: string;
  emails: string[];
}

export interface ContactImpersonationAlert {
  messageId: string;
  subject: string;
  senderDisplayName: string;
  senderEmail: string;
  matchedContactName: string;
  trustedEmails: string[];
  reason: string;
}

export interface WorkspacePermissionState {
  hasGmailModify: boolean;
  hasGmailReadonly: boolean;
  hasDriveReadonly: boolean;
  hasCalendarReadonly: boolean;
  hasContactsReadonly: boolean;
  grantedScopes: string[];
}

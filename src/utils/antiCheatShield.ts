import type {
  CalendarEventScanItem,
  ContactImpersonationAlert,
  DriveFileScanItem,
  GmailScannedMessage,
  SecurityConfig,
  SeverityLevel,
  TrustedContactItem,
  WorkspacePermissionState,
} from '../types';
import {
  DANGEROUS_EXTENSIONS,
  extractUrls,
  inspectAttachmentFilename,
  truncateText,
} from './threatEngine';

const RLO_BIDI_REGEX = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/;
const ZERO_WIDTH_REGEX = /[\u200B-\u200D\uFEFF]/;
const CYRILLIC_CHAR_REGEX = /[\u0400-\u04FF]/;
const LATIN_CHAR_REGEX = /[a-zA-Z]/;

const RISKY_DRIVE_MIMES = [
  'application/x-msdownload',
  'application/x-msdos-program',
  'application/x-sh',
  'application/x-bat',
  'application/java-archive',
  'application/vnd.android.package-archive',
  'application/vnd.google-apps.script',
  'application/x-msi',
];

const SUSPICIOUS_FILE_KEYWORDS =
  /(crack|keygen|patch|hack|cheat|aimbot|injector|loader|stealer|sifre_?list|password_?dump|fatura_?exe)/i;

const CALENDAR_PHISHING_PATTERNS: Array<{ pattern: RegExp; weight: number; reason: string }> = [
  {
    pattern: /(hesab[ıi]n[ıi]z\s+ask[ıi]ya|şifrenizi\s+doğrula|verify\s+your\s+account|password\s+expir)/i,
    weight: 30,
    reason: 'Takvim davetinde kimlik avı/doğrulama dili tespit edildi.',
  },
  {
    pattern: /(ödül\s+kazand|çekiliş|kripto|bitcoin|airdrop|gift\s*card|hediye\s+çeki|claim\s+prize)/i,
    weight: 32,
    reason: 'Spam veya sahte ödül/kripto daveti kalıpları içeriyor.',
  },
  {
    pattern: /(acil\s+ödeme|fatura\s+iptal|icra|haciz|iban|kredi\s+kart)/i,
    weight: 28,
    reason: 'Acil finansal yönlendirme veya tehdit içeren takvim açıklaması.',
  },
];

const URL_SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy', 'shorturl.at'];
const RISKY_TLDS = ['.top', '.xyz', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.zip'];

export function detectEvasionTactics(input: string): {
  hasBidiOverride: boolean;
  hasZeroWidth: boolean;
  hasHomographMix: boolean;
  hasUnsafeScheme: boolean;
  reasons: string[];
  bonusScore: number;
} {
  const value = input || '';
  const hasBidiOverride = RLO_BIDI_REGEX.test(value);
  const hasZeroWidth = ZERO_WIDTH_REGEX.test(value);
  const hasHomographMix = CYRILLIC_CHAR_REGEX.test(value) && LATIN_CHAR_REGEX.test(value);
  const hasUnsafeScheme = /(javascript:|data:text\/html)/i.test(value);

  const reasons: string[] = [];
  let bonusScore = 0;

  if (hasBidiOverride) {
    bonusScore += 65;
    reasons.push('Ters yönlü karakter (RLO / Unicode gizleme) ile dosya veya metin maskelemesi tespit edildi.');
  }
  if (hasZeroWidth) {
    bonusScore += 18;
    reasons.push('Filtre atlatmaya yönelik görünmez (zero-width) karakterler algılandı.');
  }
  if (hasHomographMix) {
    bonusScore += 36;
    reasons.push('Kiril ve Latin alfabelerinin karışık kullanıldığı taklit (homograf) saldırı izi bulundu.');
  }
  if (hasUnsafeScheme) {
    bonusScore += 45;
    reasons.push('Zararlı betik çalıştırabilecek URI şeması (javascript:/data:) algılandı.');
  }

  return { hasBidiOverride, hasZeroWidth, hasHomographMix, hasUnsafeScheme, reasons, bonusScore };
}

function severityFromScore(score: number): SeverityLevel {
  if (score >= 60) return 'malicious';
  if (score >= 25) return 'suspicious';
  return 'safe';
}

export function analyzeDriveFileRisk(raw: {
  id: string;
  name: string;
  mimeType: string;
  size?: number;
  modifiedTime?: string;
  webViewLink?: string;
  sharedWithAnyone?: boolean;
}): DriveFileScanItem {
  const name = raw.name || 'isimsiz';
  const lower = name.toLowerCase();
  const mime = (raw.mimeType || 'application/octet-stream').toLowerCase();
  let score = 0;
  const reasons: string[] = [];

  const extCheck = inspectAttachmentFilename(name);
  if (extCheck.doubleExt) {
    score += 70;
    if (extCheck.reason) reasons.push(extCheck.reason);
  } else if (DANGEROUS_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
    score += 42;
    reasons.push(`Drive üzerinde çalıştırılabilir veya makro içeren dosya tespit edildi: "${name}".`);
  }

  const evasion = detectEvasionTactics(name);
  if (evasion.bonusScore > 0) {
    score += evasion.bonusScore;
    reasons.push(...evasion.reasons);
  }

  if (RISKY_DRIVE_MIMES.includes(mime)) {
    score += 28;
    reasons.push(`Yüksek riskli Drive MIME türü algılandı (${raw.mimeType}).`);
  }

  if (SUSPICIOUS_FILE_KEYWORDS.test(lower)) {
    score += 24;
    reasons.push('Dosya adı yaygın zararlı yazılım, hile aracı veya parola sızıntısı anahtar kelimesi içeriyor.');
  }

  if (raw.sharedWithAnyone) {
    if (score >= 25) {
      score += 20;
      reasons.push('Riskli dosya herkese açık bağlantı (Anyone) ile paylaşılıyor.');
    } else if (/(şifre|sifre|parola|password|kart|iban|kimlik|vergi|maaş|bordro)/i.test(lower)) {
      score += 36;
      reasons.push('Hassas içerik taşıyabilecek dosya herkese açık paylaşım durumunda.');
    } else {
      score += 8;
      reasons.push('Dosya bağlantıya sahip herkes tarafından görüntülenebilir.');
    }
  }

  const normalized = Math.min(100, Math.max(0, Math.round(score)));
  return {
    id: raw.id,
    name: truncateText(name, 220),
    mimeType: raw.mimeType || 'application/octet-stream',
    size: Number(raw.size || 0),
    modifiedTime: raw.modifiedTime || '',
    webViewLink: raw.webViewLink || '',
    sharedWithAnyone: Boolean(raw.sharedWithAnyone),
    riskScore: normalized,
    severity: severityFromScore(normalized),
    reasons: Array.from(new Set(reasons)).slice(0, 8),
  };
}

export function analyzeCalendarEventRisk(raw: {
  id: string;
  summary?: string;
  description?: string;
  location?: string;
  organizerEmail?: string;
  startTime?: string;
  attendeeCount?: number;
  htmlLink?: string;
}): CalendarEventScanItem {
  const summary = raw.summary || '(Başlıksız Etkinlik)';
  const combined = `${summary}\n${raw.description || ''}\n${raw.location || ''}`;
  const urls = extractUrls(combined);
  let score = 0;
  const reasons: string[] = [];

  const evasion = detectEvasionTactics(combined);
  if (evasion.bonusScore > 0) {
    score += evasion.bonusScore;
    reasons.push(...evasion.reasons);
  }

  for (const p of CALENDAR_PHISHING_PATTERNS) {
    if (p.pattern.test(combined)) {
      score += p.weight;
      reasons.push(p.reason);
    }
  }

  for (const u of urls) {
    try {
      const parsed = new URL(u);
      const host = parsed.hostname.toLowerCase();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        score += 36;
        reasons.push('Takvim davetinde doğrudan IP adresine yönlendiren bağlantı var.');
        break;
      }
      if (host.includes('xn--')) {
        score += 34;
        reasons.push('Takvim davetinde taklit (Punycode) alan adlı bağlantı bulundu.');
        break;
      }
      if (RISKY_TLDS.some((tld) => host.endsWith(tld))) {
        score += 24;
        reasons.push('Takvim davetinde yüksek riskli alan adı uzantısı içeren bağlantı bulundu.');
        break;
      }
      if (URL_SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
        score += 14;
        reasons.push('Takvim davetinde hedefi gizleyen kısaltılmış bağlantı tespit edildi.');
        break;
      }
    } catch {
      // Ignore malformed URL
    }
  }

  const attendeeCount = Number(raw.attendeeCount || 0);
  if (attendeeCount >= 30 && urls.length > 0) {
    score += 16;
    reasons.push(`Toplu dış davet (${attendeeCount} katılımcı) ve dış bağlantı bir arada bulundu.`);
  }

  const normalized = Math.min(100, Math.max(0, Math.round(score)));
  return {
    id: raw.id,
    summary: truncateText(summary, 220),
    organizerEmail: truncateText(raw.organizerEmail || 'Bilinmiyor', 180),
    startTime: raw.startTime || '',
    location: truncateText(raw.location || '', 180),
    attendeeCount,
    htmlLink: raw.htmlLink || '',
    riskScore: normalized,
    severity: severityFromScore(normalized),
    reasons: Array.from(new Set(reasons)).slice(0, 8),
  };
}

function parseDisplayNameAndEmail(headerValue: string): { displayName: string; email: string } {
  const angleMatch = headerValue.match(/^"?([^"<]+?)"?\s*<([^>\s]+@[^>\s]+)>/);
  if (angleMatch) {
    return {
      displayName: angleMatch[1].trim(),
      email: angleMatch[2].toLowerCase().trim(),
    };
  }
  const plain = headerValue.match(/([^\s<>"]+@[^\s<>"]+)/);
  return {
    displayName: '',
    email: plain ? plain[1].toLowerCase().trim() : '',
  };
}

export function checkSendersAgainstContacts(
  messages: GmailScannedMessage[],
  contacts: TrustedContactItem[]
): ContactImpersonationAlert[] {
  if (messages.length === 0 || contacts.length === 0) return [];

  const byName = new Map<string, { displayName: string; emails: Set<string> }>();
  for (const c of contacts) {
    const key = c.displayName.trim().replace(/İ/g, 'i').toLowerCase();
    if (key.length < 3 || c.emails.length === 0) continue;
    const existing = byName.get(key);
    if (existing) {
      for (const e of c.emails) existing.emails.add(e.toLowerCase());
    } else {
      byName.set(key, {
        displayName: c.displayName.trim(),
        emails: new Set(c.emails.map((e) => e.toLowerCase())),
      });
    }
  }

  const alerts: ContactImpersonationAlert[] = [];
  for (const msg of messages) {
    const { displayName, email } = parseDisplayNameAndEmail(msg.sender);
    if (!displayName || !email) continue;
    const key = displayName.replace(/İ/g, 'i').toLowerCase();
    const matched = byName.get(key);
    if (matched && !matched.emails.has(email)) {
      alerts.push({
        messageId: msg.id,
        subject: msg.subject,
        senderDisplayName: displayName,
        senderEmail: email,
        matchedContactName: matched.displayName,
        trustedEmails: Array.from(matched.emails),
        reason: `Gönderici adı kayıtlı güvenilir kişiniz "${matched.displayName}" ile aynı ancak e-posta adresi eşleşmiyor (${email}).`,
      });
    }
  }

  return alerts;
}

export function computeIntegrityChecksum(payload: string): string {
  // Deterministic 32-bit FNV-1a checksum rendered in uppercase hex for policy tamper visibility
  let hash = 0x811c9dc5;
  for (let i = 0; i < payload.length; i += 1) {
    hash ^= payload.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

export interface ShieldIntegrityReport {
  score: number;
  tier: 'TAM KİLİTLİ' | 'GÜÇLÜ' | 'DENETİMDE' | 'RİSKLİ';
  checksum: string;
  activeLayers: number;
  totalLayers: number;
  connectedAppsCount: number;
  warnings: string[];
}

export function computeShieldIntegrity(params: {
  emailVerified: boolean;
  config: SecurityConfig;
  permissions: WorkspacePermissionState;
  firestoreConnected: boolean;
}): ShieldIntegrityReport {
  const { emailVerified, config, permissions, firestoreConnected } = params;
  const warnings: string[] = [];
  let score = 0;

  if (emailVerified) score += 12;
  else warnings.push('E-posta adresiniz henüz doğrulanmamış.');

  if (firestoreConnected) score += 10;
  else warnings.push('Veritabanı bütünlük bağlantısı çevrimdışı.');

  const shieldChecks = [
    config.autoScanAttachments,
    config.phishingShield,
    config.linkInspector,
    config.blockDangerousExtensions,
    config.autoQuarantineLabel,
    config.doubleConfirmDelete,
    config.strictIdentityCheck !== false,
  ];
  const activeLayers = shieldChecks.filter(Boolean).length;
  score += Math.round((activeLayers / shieldChecks.length) * 32);
  if (activeLayers < shieldChecks.length) {
    warnings.push(`${shieldChecks.length - activeLayers} güvenlik kalkanı katmanı devre dışı.`);
  }

  if (config.isLocked) score += 12;
  else warnings.push('Güvenlik politikası henüz kilitlenmemiş.');

  if (config.autoVaultEnabled) score += 8;

  const appFlags = [
    permissions.hasGmailModify,
    permissions.hasDriveReadonly,
    permissions.hasCalendarReadonly,
    permissions.hasContactsReadonly,
  ];
  const connectedAppsCount = appFlags.filter(Boolean).length;
  score += Math.round((connectedAppsCount / appFlags.length) * 26);

  if (!permissions.hasGmailModify) warnings.push('Gmail koruma izni aktif değil.');
  if (!permissions.hasDriveReadonly) warnings.push('Google Drive kalkan izni verilmedi.');
  if (!permissions.hasCalendarReadonly) warnings.push('Google Calendar kalkan izni verilmedi.');
  if (!permissions.hasContactsReadonly) warnings.push('Google Kişiler taklit denetim izni verilmedi.');

  const normalizedScore = Math.min(100, Math.max(0, score));
  const tier: ShieldIntegrityReport['tier'] =
    config.isLocked && normalizedScore >= 85
      ? 'TAM KİLİTLİ'
      : normalizedScore >= 70
      ? 'GÜÇLÜ'
      : normalizedScore >= 45
      ? 'DENETİMDE'
      : 'RİSKLİ';

  const checksum = computeIntegrityChecksum(
    [
      config.ownerId,
      config.isLocked ? 'L1' : 'L0',
      shieldChecks.map((b) => (b ? '1' : '0')).join(''),
      appFlags.map((b) => (b ? '1' : '0')).join(''),
      config.autoVaultEnabled ? 'V1' : 'V0',
      config.autoTrashEnabled ? 'T1' : 'T0',
    ].join(':')
  );

  return {
    score: normalizedScore,
    tier,
    checksum,
    activeLayers,
    totalLayers: shieldChecks.length,
    connectedAppsCount,
    warnings,
  };
}

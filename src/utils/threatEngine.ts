import type {
  AttachmentMeta,
  ScanPolicyFlags,
  SeverityLevel,
  ThreatAssessment,
} from '../types';

export const DANGEROUS_EXTENSIONS = [
  '.exe',
  '.bat',
  '.cmd',
  '.com',
  '.pif',
  '.scr',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.wsf',
  '.wsh',
  '.ps1',
  '.psm1',
  '.msi',
  '.msp',
  '.hta',
  '.jar',
  '.lnk',
  '.reg',
  '.iso',
  '.img',
  '.docm',
  '.xlsm',
  '.pptm',
  '.dotm',
  '.xltm',
  '.chm',
  '.cpl',
  '.dll',
  '.apk',
];

export const ARCHIVE_EXTENSIONS = ['.zip', '.rar', '.7z', '.tar', '.gz'];

const SAFE_DOC_EXTENSIONS = [
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.txt',
  '.csv',
  '.jpg',
  '.jpeg',
  '.png',
];

const URL_SHORTENERS = [
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'cutt.ly',
  'rebrand.ly',
  'rb.gy',
  'shorturl.at',
];

const RISKY_TLDS = ['.zip', '.mov', '.top', '.xyz', '.click', '.tk', '.ml', '.ga', '.cf', '.gq'];

const PHISHING_PATTERNS: { pattern: RegExp; weight: number; label: string }[] = [
  {
    pattern: /(hesab[ıi]n[ıi]z\s+(ask[ıi]ya|kapat[ıi]l|engell)|account\s+(suspended|locked|deactivated))/i,
    weight: 30,
    label: 'Hesap askıya alma veya kapatma tehdidi içeren aciliyet dili tespit edildi.',
  },
  {
    pattern: /(şifrenizi\s+(güncelle|sıfırla|doğrula|onayla)|password\s+(reset|verify|expir))/i,
    weight: 28,
    label: 'Şifre sıfırlama veya kimlik doğrulama talebi içeriyor.',
  },
  {
    pattern: /(acil\s+(ödeme|havale|transfer|işlem)|immediate\s+(payment|action|wire)|urgent\s+wire)/i,
    weight: 25,
    label: 'Acil finansal işlem veya baskı oluşturma ifadesi bulundu.',
  },
  {
    pattern: /(iban\s*(değiş|bilgi)|banka\s+bilgi|kredi\s+kart[ıi]\s+bilgi|kart\s+doğrula|cvv)/i,
    weight: 32,
    label: 'Hassas banka veya kart bilgisi talep eden ifade algılandı.',
  },
  {
    pattern: /(icra\s+takib|vergi\s+borc|haciz\s+uyar|ceza\s+makbuz|e-?devlet\s+iade)/i,
    weight: 26,
    label: 'Resmi kurum veya hukuki yaptırım taklidi şüphesi mevcut.',
  },
  {
    pattern: /(ödül\s+kazand|çekiliş\s+kazand|kripto\s+airdrop|claim\s+your\s+prize|verify\s+immediately)/i,
    weight: 22,
    label: 'Sahte ödül veya oltalama kampanyası kalıpları tespit edildi.',
  },
  {
    pattern: /(giriş\s+yapmak\s+için\s+t[ıi]kla|click\s+here\s+to\s+verify|confirm\s+your\s+identity)/i,
    weight: 24,
    label: 'Kimlik doğrulama amaçlı yönlendirme çağrısı tespit edildi.',
  },
];

export const DEFAULT_POLICY_FLAGS: ScanPolicyFlags = {
  autoScanAttachments: true,
  phishingShield: true,
  linkInspector: true,
  blockDangerousExtensions: true,
};

export interface MessageHeuristicInput {
  subject: string;
  sender: string;
  replyTo?: string;
  snippet: string;
  bodyText?: string;
  authResults?: string;
  attachments: AttachmentMeta[];
}

export function sanitizeFirestoreId(raw: string): string {
  const cleaned = (raw || 'item')
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .replace(/_{2,}/g, '_')
    .slice(0, 128);
  return cleaned.length > 0 ? cleaned : 'item';
}

export function truncateText(value: string, maxLen: number): string {
  if (!value) return '';
  if (value.length <= maxLen) return value;
  return `${value.slice(0, Math.max(0, maxLen - 1))}…`;
}

export const MAX_DOC_INLINE_BYTES = 15 * 1024 * 1024;
export const MAX_ANY_FILE_BYTES = 10 * 1024 * 1024 * 1024; // 10 GB

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(2)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
}

export function parseEmailDomain(headerValue: string): string {
  if (!headerValue) return '';
  const angleMatch = headerValue.match(/<[^>]*@([^>\s]+)>/);
  if (angleMatch?.[1]) {
    return angleMatch[1].toLowerCase().trim();
  }
  const plainMatch = headerValue.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return plainMatch?.[1] ? plainMatch[1].toLowerCase().trim() : '';
}

export function getRootDomain(domain: string): string {
  const parts = domain.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (['com.tr', 'org.tr', 'net.tr', 'gov.tr', 'edu.tr', 'co.uk', 'gov.uk'].includes(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function extractUrls(text: string): string[] {
  if (!text) return [];
  const matches = text.match(/https?:\/\/[^\s"'<>()]+/gi) || [];
  const unique = Array.from(new Set(matches.map((u) => u.replace(/[.,;!?]+$/, ''))));
  return unique.slice(0, 25);
}

export function inspectAttachmentFilename(filename: string): {
  suspicious: boolean;
  doubleExt: boolean;
  isArchive: boolean;
  reason: string | null;
} {
  const lower = (filename || '').toLowerCase().trim();
  if (!lower) {
    return { suspicious: false, doubleExt: false, isArchive: false, reason: null };
  }

  const parts = lower.split('.').filter(Boolean);
  const lastExt = parts.length >= 2 ? `.${parts[parts.length - 1]}` : '';
  const prevExt = parts.length >= 3 ? `.${parts[parts.length - 2]}` : '';

  const isDangerous = DANGEROUS_EXTENSIONS.includes(lastExt);
  const isDouble = isDangerous && SAFE_DOC_EXTENSIONS.includes(prevExt);
  const isArchive = ARCHIVE_EXTENSIONS.includes(lastExt);

  if (isDouble) {
    return {
      suspicious: true,
      doubleExt: true,
      isArchive: false,
      reason: `Gizlenmiş çift uzantılı çalıştırılabilir dosya tespit edildi: "${filename}" (${prevExt}${lastExt}).`,
    };
  }

  if (isDangerous) {
    return {
      suspicious: true,
      doubleExt: false,
      isArchive: false,
      reason: `Yüksek riskli veya makro içeren dosya uzantısı algılandı: "${filename}" (${lastExt}).`,
    };
  }

  return { suspicious: false, doubleExt: false, isArchive, reason: null };
}

export function analyzeMessageHeuristics(
  input: MessageHeuristicInput,
  policy: ScanPolicyFlags = DEFAULT_POLICY_FLAGS
): ThreatAssessment {
  let score = 0;
  const reasons: string[] = [];
  const suspiciousAttachments: string[] = [];
  const combinedText = `${input.subject}\n${input.snippet}\n${input.bodyText || ''}`;
  const urls = extractUrls(combinedText);

  // 1. Attachment extension & double-extension checks
  if (policy.autoScanAttachments || policy.blockDangerousExtensions) {
    for (const att of input.attachments) {
      const check = inspectAttachmentFilename(att.filename);
      if (check.suspicious && policy.blockDangerousExtensions) {
        score += check.doubleExt ? 68 : 48;
        suspiciousAttachments.push(att.filename);
        if (check.reason) reasons.push(check.reason);
      } else if (check.isArchive && policy.autoScanAttachments) {
        const hasUrgentContext = /(fatura|dekont|ödeme|invoice|payment|sözleşme)/i.test(combinedText);
        if (hasUrgentContext) {
          score += 24;
          suspiciousAttachments.push(att.filename);
          reasons.push(`Ödeme veya fatura bağlamlı sıkıştırılmış arşiv eki incelenmeli: "${att.filename}".`);
        }
      }
    }
  }

  // 1b. Anti-cheat evasion tactics (Unicode RLO spoofing, zero-width chars, Cyrillic homographs)
  const evasionText = `${input.subject}\n${input.sender}\n${input.attachments.map((a) => a.filename).join('\n')}`;
  if (/[\u202A-\u202E\u2066-\u2069\u200E\u200F]/.test(evasionText)) {
    score += 62;
    reasons.push('Ters yönlü karakter (RLO / Unicode) ile uzantı veya gönderici gizleme saldırısı tespit edildi.');
  }
  if (/[\u200B-\u200D\uFEFF]/.test(input.subject || '')) {
    score += 18;
    reasons.push('Konu başlığında filtre atlatmaya yönelik görünmez (zero-width) karakter bulundu.');
  }
  if (/[\u0400-\u04FF]/.test(input.sender || '') && /[a-zA-Z]/.test(input.sender || '')) {
    score += 36;
    reasons.push('Gönderici adresinde Kiril ve Latin karakter karışımı (homograf taklit saldırısı) algılandı.');
  }

  // 2. Header spoofing & authentication results
  if (policy.phishingShield) {
    const authLower = (input.authResults || '').toLowerCase();
    if (/(spf=fail|spf=softfail)/.test(authLower)) {
      score += 22;
      reasons.push('Gönderici SPF doğrulaması başarısız oldu.');
    }
    if (/dkim=fail/.test(authLower)) {
      score += 22;
      reasons.push('E-posta DKIM imzası doğrulanamadı.');
    }
    if (/dmarc=fail/.test(authLower)) {
      score += 24;
      reasons.push('DMARC alan adı güvenlik denetimi başarısız oldu.');
    }

    const fromDomain = parseEmailDomain(input.sender);
    const replyDomain = parseEmailDomain(input.replyTo || '');
    if (fromDomain && replyDomain && getRootDomain(fromDomain) !== getRootDomain(replyDomain)) {
      score += 25;
      reasons.push(`Gönderici (${fromDomain}) ile yanıt adresi (${replyDomain}) farklı alan adlarına ait.`);
    }

    // 3. Turkish & English phishing language checks
    for (const item of PHISHING_PATTERNS) {
      if (item.pattern.test(combinedText)) {
        score += item.weight;
        reasons.push(item.label);
      }
    }
  }

  // 4. Suspicious link inspection
  if (policy.linkInspector && urls.length > 0) {
    let rawIpFound = false;
    let punycodeFound = false;
    let riskyTldFound = false;
    let shortenerFound = false;
    let insecureHttpFound = false;

    for (const urlStr of urls) {
      try {
        const parsed = new URL(urlStr);
        const host = parsed.hostname.toLowerCase();
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
          rawIpFound = true;
        }
        if (host.includes('xn--')) {
          punycodeFound = true;
        }
        if (RISKY_TLDS.some((tld) => host.endsWith(tld))) {
          riskyTldFound = true;
        }
        if (URL_SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
          shortenerFound = true;
        }
        if (parsed.protocol === 'http:') {
          insecureHttpFound = true;
        }
      } catch {
        // Ignore malformed URLs
      }
    }

    if (rawIpFound) {
      score += 36;
      reasons.push('Doğrudan IP adresine yönlendiren şüpheli bağlantı tespit edildi.');
    }
    if (punycodeFound) {
      score += 34;
      reasons.push('Taklit alan adı (Punycode / xn--) içeren bağlantı bulundu.');
    }
    if (riskyTldFound) {
      score += 26;
      reasons.push('Yüksek riskli uzantıya sahip dış web bağlantısı içeriyor.');
    }
    if (shortenerFound) {
      score += 14;
      reasons.push('Gerçek hedefi gizleyen kısaltılmış bağlantı tespit edildi.');
    }
    if (insecureHttpFound && /(şifre|giriş|doğrula|ödeme|banka|password|login)/i.test(combinedText)) {
      score += 20;
      reasons.push('Şifrelemesiz HTTP bağlantısı üzerinden hassas işlem yönlendirmesi içeriyor.');
    }
  }

  const normalizedScore = Math.min(100, Math.max(0, Math.round(score)));
  const severity: SeverityLevel =
    normalizedScore >= 60 ? 'malicious' : normalizedScore >= 25 ? 'suspicious' : 'safe';

  const uniqueReasons = Array.from(new Set(reasons)).slice(0, 12);

  let summary = 'Belirgin bir zararlı ek, kimlik avı veya sahte bağlantı bulgusu tespit edilmedi.';
  if (severity === 'malicious') {
    summary = `Kritik tehdit riski (%${normalizedScore}): ${uniqueReasons[0] || 'Güvenlik politikası ihlali tespit edildi.'} Hemen karantinaya alınması veya çöp kutusuna taşınması önerilir.`;
  } else if (severity === 'suspicious') {
    summary = `Şüpheli içerik tespit edildi (%${normalizedScore}): ${uniqueReasons[0] || 'Ek inceleme önerilir.'} Bağlantılara tıklamadan ve ekleri açmadan önce derin analiz çalıştırın.`;
  }

  const recommendedAction: 'allow' | 'quarantine' | 'trash' =
    severity === 'malicious' ? 'trash' : severity === 'suspicious' ? 'quarantine' : 'allow';

  return {
    riskScore: normalizedScore,
    severity,
    reasons: uniqueReasons,
    summary: truncateText(summary, 1200),
    recommendedAction,
    detectedUrls: urls.slice(0, 15),
    suspiciousAttachments: Array.from(new Set(suspiciousAttachments)).slice(0, 15),
  };
}

export function getMimeTypeForDocument(fileName: string, providedMime?: string): string | null {
  const lower = (fileName || '').toLowerCase();
  if (lower.endsWith('.pdf')) return 'application/pdf';
  if (lower.endsWith('.docx')) {
    return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  }
  if (lower.endsWith('.xlsx')) {
    return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  }
  if (lower.endsWith('.pptx')) {
    return 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
  }

  const allowedMimes = [
    'application/pdf',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  ];
  if (providedMime && allowedMimes.includes(providedMime)) {
    return providedMime;
  }
  return null;
}

export function isValidGmailId(id: string): boolean {
  return /^[a-zA-Z0-9_-]{1,128}$/.test(id);
}

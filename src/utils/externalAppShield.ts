import type { SeverityLevel } from '../types';
import { detectEvasionTactics } from './antiCheatShield';
import { extractUrls, inspectAttachmentFilename, truncateText } from './threatEngine';

export type ExternalPlatform = 'discord' | 'whatsapp' | 'telegram' | 'instagram' | 'sms';

export interface ExternalMessageScanResult {
  platform: ExternalPlatform;
  sender: string;
  textPreview: string;
  riskScore: number;
  severity: SeverityLevel;
  verdict: string;
  detectedUrls: string[];
  reasons: string[];
  recommendations: string[];
  scannedAt: string;
}

export interface WhatsAppParsedMessage {
  lineNumber: number;
  timestamp: string;
  sender: string;
  text: string;
  riskScore: number;
  severity: SeverityLevel;
  reasons: string[];
  detectedUrls: string[];
}

export interface WhatsAppExportAudit {
  totalMessages: number;
  safeCount: number;
  suspiciousCount: number;
  maliciousCount: number;
  flaggedMessages: WhatsAppParsedMessage[];
}

export interface DiscordUserProfile {
  id: string;
  username: string;
  globalName: string;
  avatarUrl: string;
  emailVerified: boolean;
  mfaEnabled: boolean;
}

export interface DiscordGuildScanItem {
  id: string;
  name: string;
  isOwner: boolean;
  hasAdminPerm: boolean;
  riskScore: number;
  severity: SeverityLevel;
  reasons: string[];
}

export interface DiscordSecurityReport {
  user: DiscordUserProfile;
  guilds: DiscordGuildScanItem[];
  accountRiskScore: number;
  accountSeverity: SeverityLevel;
  accountFindings: string[];
  scannedAt: string;
}

const URL_SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy', 'shorturl.at', 'is.gd'];
const RISKY_TLDS = ['.top', '.xyz', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.mov', '.ru', '.gift'];

const DISCORD_PATTERNS: Array<{ pattern: RegExp; weight: number; reason: string }> = [
  {
    pattern: /(free\s*nitro|bedava\s*nitro|discord\s*gift|nitro\s*drop|steamcommunity|steam\s*gift|50\$\s*gift)/i,
    weight: 42,
    reason: 'Sahte Discord Nitro veya Steam hediye tuzağı kalıbı tespit edildi.',
  },
  {
    pattern: /(try\s*my\s*game|test\s*my\s*game|oyunumu\s*dene|beta\s*build|cracked|keygen|aimbot|cheat|injector)/i,
    weight: 38,
    reason: 'Sosyal mühendislik ile zararlı çalıştırılabilir dosya indirtme girişimi (oyun/hile testi tuzağı).',
  },
  {
    pattern: /(scan\s*(this|the)?\s*qr|qr\s*kodu\s*tara|token\s*grab|verify\s*with\s*discord|hesab[ıi]n[ıi]z\s*banlan)/i,
    weight: 45,
    reason: 'Discord QR kod veya token ele geçirme (account takeover) girişimi algılandı.',
  },
  {
    pattern: /(airdrop|crypto\s*giveaway|elon\s*musk|claim\s*eth|claim\s*btc|double\s*your)/i,
    weight: 36,
    reason: 'Sahte kripto çekilişi veya cüzdan boşaltma (drainer) dili içeriyor.',
  },
];

const WHATSAPP_PATTERNS: Array<{ pattern: RegExp; weight: number; reason: string }> = [
  {
    pattern: /(6\s*haneli\s*kod|doğrulama\s*kodu|whatsapp\s*kod|yanl[ıi]şl[ıi]kla\s*kod|send\s*me\s*the\s*code|verification\s*code)/i,
    weight: 56,
    reason: 'WhatsApp hesap çalma (6 haneli OTP doğrulama kodu ele geçirme) girişimi tespit edildi.',
  },
  {
    pattern: /(anne\s*yeni\s*numaram|baba\s*yeni\s*numaram|telefonum\s*bozuldu.*para|acil\s*iban|arkadaş[ıi]m\s*borç|hemen\s*havale)/i,
    weight: 48,
    reason: 'Yakın/aile taklidi veya acil para/IBAN dolandırıcılığı dili bulundu.',
  },
  {
    pattern: /(ptt\s*kargo|kargonuz\s*bekliyor|teslim\s*edilemedi|gümrük\s*ücret|e-?devlet|icra\s*takip|haciz|ceza\s*ödeme)/i,
    weight: 44,
    reason: 'Sahte kargo, e-Devlet veya icra/ceza bildirimi ile oltalama kalıbı tespit edildi.',
  },
  {
    pattern: /(whatsapp\s*(plus|gold|pembe|pink)|gb\s*whatsapp|\.apk\b)/i,
    weight: 50,
    reason: 'Resmi olmayan zararlı WhatsApp APK/sürüm yönlendirmesi içeriyor.',
  },
  {
    pattern: /(günlük\s*\d+\s*tl|evden\s*çalış.*para|beğen\s*kazan|görev\s*yap\s*kazan|kripto\s*yat[ıi]r[ıi]m\s*grup)/i,
    weight: 34,
    reason: 'Sahte iş ilanı / görev yap kazan veya yatırım grubu dolandırıcılığı kalıbı.',
  },
];

const TELEGRAM_IG_PATTERNS: Array<{ pattern: RegExp; weight: number; reason: string }> = [
  {
    pattern: /(telif\s*hakk[ıi]|copyright\s*infringement|mavi\s*tik|blue\s*badge|hesab[ıi]n[ıi]z\s*24\s*saat|appeal\s*form)/i,
    weight: 46,
    reason: 'Sahte telif hakkı veya mavi tik hesap kapatma oltalaması tespit edildi.',
  },
  {
    pattern: /(pump|signal\s*group|sinyal\s*grup|garanti\s*kazanç|seed\s*phrase|kurtarma\s*kelime|wallet\s*connect)/i,
    weight: 44,
    reason: 'Kripto dolandırıcılığı veya cüzdan kurtarma kelimesi (seed phrase) avı tespit edildi.',
  },
  {
    pattern: /(şifrenizi\s*doğrula|verify\s*account|login\s*immediately|hesab[ıi]n[ıi]z\s*ask[ıi]ya|çekiliş\s*kazand[ıi]n[ıi]z)/i,
    weight: 38,
    reason: 'Genel kimlik avı veya sahte çekiliş yönlendirmesi içeriyor.',
  },
];

const LOOKALIKE_BRAND_DOMAINS: Array<{ regex: RegExp; brand: string }> = [
  { regex: /(discrod|dlscord|discorcl|disc0rd|discord-?nitro|discord-?gift|discordapp\.(?!com))/i, brand: 'Discord' },
  { regex: /(whatsap[^p]|wathsapp|whats-?app-?web|whastapp|wa-?bonus)/i, brand: 'WhatsApp' },
  { regex: /(telegrarn|te1egram|t-?me-?login|telegram-?verify)/i, brand: 'Telegram' },
  { regex: /(lnstagram|instagran|instagram-?help|meta-?copyright|edeviet|e-?devlet-?iade)/i, brand: 'Instagram / e-Devlet' },
  { regex: /(steamcomnunity|stearncommunity|steam-?gift)/i, brand: 'Steam' },
];

function scoreToSeverity(score: number): SeverityLevel {
  if (score >= 60) return 'malicious';
  if (score >= 25) return 'suspicious';
  return 'safe';
}

function buildRecommendations(severity: SeverityLevel, platform: ExternalPlatform): string[] {
  if (severity === 'safe') {
    return [
      'Belirgin bir zararlı kalıp bulunmadı; yine de beklenmeyen dosya veya kod paylaşımlarına karşı dikkatli olun.',
    ];
  }
  const common = [
    'Mesajdaki hiçbir bağlantıya tıklamayın ve ekli dosyayı açmayın/kurmayın.',
    'Gönderen kişiyi başka bir güvenli kanaldan (doğrudan telefon araması gibi) teyit edin.',
  ];
  if (platform === 'discord') {
    return [
      ...common,
      'Discord QR kodunu taramayın, şifrenizi ve 2FA kodunuzu paylaşmayın; şüpheli kullanıcıyı engelleyip bildirin.',
    ];
  }
  if (platform === 'whatsapp') {
    return [
      ...common,
      '6 haneli SMS/WhatsApp doğrulama kodunu kesinlikle kimseye vermeyin ve iki adımlı doğrulama PIN’ini etkinleştirin.',
    ];
  }
  return [
    ...common,
    'Hesabınızda iki faktörlü kimlik doğrulamayı (2FA) açın ve şüpheli hesabı uygulama içinden şikayet edin.',
  ];
}

export function analyzeExternalMessageRisk(input: {
  platform: ExternalPlatform;
  sender?: string;
  text: string;
  fileName?: string;
}): ExternalMessageScanResult {
  const platform = input.platform;
  const sender = truncateText((input.sender || '').trim(), 160);
  const text = input.text || '';
  const fileName = (input.fileName || '').trim();
  const combined = `${sender}\n${text}\n${fileName}`;

  let score = 0;
  const reasons: string[] = [];

  // Anti-cheat Unicode / homograph evasion check
  const evasion = detectEvasionTactics(combined);
  if (evasion.bonusScore > 0) {
    score += evasion.bonusScore;
    reasons.push(...evasion.reasons);
  }

  // Optional file name inspection
  if (fileName) {
    const fnCheck = inspectAttachmentFilename(fileName);
    if (fnCheck.doubleExt) {
      score += 70;
      if (fnCheck.reason) reasons.push(fnCheck.reason);
    } else if (fnCheck.suspicious) {
      score += 48;
      if (fnCheck.reason) reasons.push(fnCheck.reason);
    } else if (/\.(apk|scr|bat|cmd|ps1|vbs|exe|msi|jar)$/i.test(fileName)) {
      score += 48;
      reasons.push(`Yüksek riskli dosya uzantısı algılandı: "${fileName}".`);
    }
  }

  // Platform-targeted heuristics (plus cross-platform scam patterns)
  if (platform === 'discord') {
    for (const p of DISCORD_PATTERNS) {
      if (p.pattern.test(combined)) {
        score += p.weight;
        reasons.push(p.reason);
      }
    }
  } else if (platform === 'whatsapp' || platform === 'sms') {
    for (const p of WHATSAPP_PATTERNS) {
      if (p.pattern.test(combined)) {
        score += p.weight;
        reasons.push(p.reason);
      }
    }
  } else {
    for (const p of TELEGRAM_IG_PATTERNS) {
      if (p.pattern.test(combined)) {
        score += p.weight;
        reasons.push(p.reason);
      }
    }
  }

  // Secondary cross-platform patterns (e.g. OTP sent via Discord or Nitro sent via WhatsApp)
  const crossCheckPatterns = [
    ...DISCORD_PATTERNS,
    ...WHATSAPP_PATTERNS,
    ...TELEGRAM_IG_PATTERNS,
  ];
  for (const p of crossCheckPatterns) {
    if (p.pattern.test(combined) && !reasons.includes(p.reason)) {
      score += Math.round(p.weight * 0.75);
      reasons.push(p.reason);
    }
  }

  // URL analysis
  const urls = extractUrls(combined);
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        score += 40;
        reasons.push(`Doğrudan IP adresine yönlendiren şüpheli bağlantı: ${host}`);
        continue;
      }
      if (host.includes('xn--')) {
        score += 38;
        reasons.push(`Taklit (Punycode) alan adlı bağlantı tespit edildi: ${host}`);
        continue;
      }
      for (const look of LOOKALIKE_BRAND_DOMAINS) {
        if (look.regex.test(host)) {
          score += 55;
          reasons.push(`${look.brand} markasını taklit eden sahte alan adı bulundu: ${host}`);
          break;
        }
      }
      if (RISKY_TLDS.some((tld) => host.endsWith(tld))) {
        score += 26;
        reasons.push(`Yüksek riskli alan adı uzantısı içeren bağlantı: ${host}`);
      } else if (URL_SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
        score += 18;
        reasons.push(`Hedefi gizleyen kısaltılmış bağlantı tespit edildi: ${host}`);
      }
      if (/(\.exe|\.apk|\.scr|\.bat|\.zip|\.rar)(\?|$)/i.test(parsed.pathname)) {
        score += 34;
        reasons.push('Bağlantı doğrudan çalıştırılabilir/paket dosya indirmeye işaret ediyor.');
      }
    } catch {
      // Ignore malformed URL
    }
  }

  // Text-only domain lookalike check (even when protocol is omitted)
  for (const look of LOOKALIKE_BRAND_DOMAINS) {
    if (look.regex.test(combined) && !reasons.some((r) => r.includes(look.brand))) {
      score += 46;
      reasons.push(`Metinde ${look.brand} markasını taklit eden sahte adres kalıbı bulundu.`);
    }
  }

  const normalizedScore = Math.min(100, Math.max(0, Math.round(score)));
  const severity = scoreToSeverity(normalizedScore);

  const verdict =
    severity === 'malicious'
      ? 'Yüksek Tehlike — Oltalama, dolandırıcılık veya zararlı dosya riski çok yüksek.'
      : severity === 'suspicious'
      ? 'Şüpheli İçerik — Bağlantılara tıklamadan ve kod paylaşmadan önce doğrulayın.'
      : 'Temiz Görünüyor — Bilinen bir dolandırıcılık veya gizleme kalıbına rastlanmadı.';

  return {
    platform,
    sender: sender || 'Bilinmiyor',
    textPreview: truncateText(text.trim(), 280),
    riskScore: normalizedScore,
    severity,
    verdict,
    detectedUrls: urls.slice(0, 10),
    reasons: Array.from(new Set(reasons)).slice(0, 8),
    recommendations: buildRecommendations(severity, platform),
    scannedAt: new Date().toISOString(),
  };
}

// Matches both Android ("25.12.2026 14:32 - Ali: Mesaj") and iOS ("[25.12.2026 14:32:10] Ali: Mesaj") exports
const WA_LINE_REGEX =
  /^(?:\[?(\d{1,2}[./-]\d{1,2}[./-]\d{2,4}[,\s]+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APap][Mm])?)\]?(?:\s*-\s*|\s+))([^:\n]{1,60}):\s+(.+)$/;

export function parseWhatsAppExport(rawText: string, maxLines = 2000): WhatsAppExportAudit {
  const lines = rawText.split(/\r?\n/).slice(0, maxLines);
  let totalMessages = 0;
  let safeCount = 0;
  let suspiciousCount = 0;
  let maliciousCount = 0;
  const flaggedMessages: WhatsAppParsedMessage[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    const match = line.match(WA_LINE_REGEX);
    if (!match) continue;

    const timestamp = match[1].trim();
    const sender = match[2].trim();
    const text = match[3].trim();
    if (/^(mesajlar ve aramalar uçtan uca|messages and calls are end-to-end)/i.test(text)) {
      continue;
    }

    totalMessages += 1;
    const result = analyzeExternalMessageRisk({
      platform: 'whatsapp',
      sender,
      text,
    });

    if (result.severity === 'malicious') {
      maliciousCount += 1;
      flaggedMessages.push({
        lineNumber: i + 1,
        timestamp,
        sender,
        text: truncateText(text, 240),
        riskScore: result.riskScore,
        severity: result.severity,
        reasons: result.reasons,
        detectedUrls: result.detectedUrls,
      });
    } else if (result.severity === 'suspicious') {
      suspiciousCount += 1;
      flaggedMessages.push({
        lineNumber: i + 1,
        timestamp,
        sender,
        text: truncateText(text, 240),
        riskScore: result.riskScore,
        severity: result.severity,
        reasons: result.reasons,
        detectedUrls: result.detectedUrls,
      });
    } else {
      safeCount += 1;
    }
  }

  flaggedMessages.sort((a, b) => b.riskScore - a.riskScore);
  return {
    totalMessages,
    safeCount,
    suspiciousCount,
    maliciousCount,
    flaggedMessages: flaggedMessages.slice(0, 100),
  };
}

const SUSPICIOUS_GUILD_PATTERNS: Array<{ pattern: RegExp; weight: number; reason: string }> = [
  {
    pattern: /(free\s*nitro|bedava\s*nitro|nitro\s*reward|nitro\s*drop|gift\s*nitro)/i,
    weight: 48,
    reason: 'Sunucu adı sahte Discord Nitro / hediye dolandırıcılığı kalıbı içeriyor.',
  },
  {
    pattern: /(cheat|hack|aimbot|spoofer|crack|keygen|stealer|rat\s*server|token)/i,
    weight: 42,
    reason: 'Sunucu adı hile yazılımı, crack veya zararlı araç dağıtımıyla ilişkili olabilir.',
  },
  {
    pattern: /(airdrop|crypto\s*pump|free\s*btc|free\s*eth|forex\s*signal|100x|giveaway)/i,
    weight: 30,
    reason: 'Sunucu adı kripto çekilişi veya yüksek riskli finansal spam kalıbı taşıyor.',
  },
  {
    pattern: /(nsfw\s*leak|onlyfans\s*leak|ifşa|verify\s*restore|captcha\s*bot)/i,
    weight: 34,
    reason: 'Sunucu adı sızıntı veya sahte doğrulama botu tuzağı riski taşıyor.',
  },
];

export function analyzeDiscordAccountAndGuilds(
  rawUser: {
    id: string;
    username: string;
    global_name?: string | null;
    avatar?: string | null;
    verified?: boolean;
    mfa_enabled?: boolean;
  },
  rawGuilds: Array<{
    id: string;
    name: string;
    owner?: boolean;
    permissions?: string;
  }>,
): DiscordSecurityReport {
  const user: DiscordUserProfile = {
    id: rawUser.id,
    username: rawUser.username,
    globalName: rawUser.global_name || rawUser.username,
    avatarUrl: rawUser.avatar
      ? `https://cdn.discordapp.com/avatars/${rawUser.id}/${rawUser.avatar}.png?size=128`
      : '',
    emailVerified: Boolean(rawUser.verified),
    mfaEnabled: Boolean(rawUser.mfa_enabled),
  };

  let accountRiskScore = 0;
  const accountFindings: string[] = [];

  if (!user.mfaEnabled) {
    accountRiskScore += 45;
    accountFindings.push('Discord hesabınızda 2FA (İki Aşamalı Doğrulama) kapalı. Token/şifre çalınmasına karşı yüksek risk.');
  }
  if (!user.emailVerified) {
    accountRiskScore += 30;
    accountFindings.push('Discord e-posta adresiniz doğrulanmamış.');
  }

  const guilds: DiscordGuildScanItem[] = rawGuilds.map((g) => {
    const name = g.name || '(İsimsiz Sunucu)';
    let score = 0;
    const reasons: string[] = [];

    const evasion = detectEvasionTactics(name);
    if (evasion.bonusScore > 0) {
      score += evasion.bonusScore;
      reasons.push(...evasion.reasons);
    }

    for (const p of SUSPICIOUS_GUILD_PATTERNS) {
      if (p.pattern.test(name)) {
        score += p.weight;
        reasons.push(p.reason);
      }
    }

    let hasAdminPerm = Boolean(g.owner);
    if (g.permissions) {
      try {
        const permBits = BigInt(g.permissions);
        if ((permBits & BigInt(0x8)) === BigInt(0x8)) {
          hasAdminPerm = true;
        }
      } catch {
        // Ignore invalid permission string
      }
    }

    if (score >= 25 && hasAdminPerm) {
      score += 12;
      reasons.push('Riskli görünen bu sunucuda Yönetici / Kurucu yetkiniz bulunuyor.');
    }

    const normalized = Math.min(100, Math.max(0, Math.round(score)));
    return {
      id: g.id,
      name: truncateText(name, 140),
      isOwner: Boolean(g.owner),
      hasAdminPerm,
      riskScore: normalized,
      severity: scoreToSeverity(normalized),
      reasons: Array.from(new Set(reasons)).slice(0, 6),
    };
  });

  guilds.sort((a, b) => b.riskScore - a.riskScore);
  const riskyGuildCount = guilds.filter((g) => g.severity !== 'safe').length;
  if (riskyGuildCount > 0) {
    accountRiskScore += Math.min(25, riskyGuildCount * 8);
    accountFindings.push(`${riskyGuildCount} katıldığınız Discord sunucusu şüpheli/yüksek riskli isim veya gizleme kalıbı içeriyor.`);
  }

  const finalAccountScore = Math.min(100, Math.max(0, accountRiskScore));
  return {
    user,
    guilds,
    accountRiskScore: finalAccountScore,
    accountSeverity: scoreToSeverity(finalAccountScore),
    accountFindings,
    scannedAt: new Date().toISOString(),
  };
}

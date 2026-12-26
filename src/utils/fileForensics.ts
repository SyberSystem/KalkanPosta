import type { LocalFileForensicReport, SeverityLevel } from '../types';
import {
  ARCHIVE_EXTENSIONS,
  DANGEROUS_EXTENSIONS,
  MAX_ANY_FILE_BYTES,
  extractUrls,
  formatBytes,
  inspectAttachmentFilename,
  truncateText,
} from './threatEngine';

export const MAX_FULL_HASH_BYTES = 128 * 1024 * 1024; // 128 MB exact SHA-256 in browser
const HEAD_SLICE_BYTES = 512 * 1024; // 512 KB
const MID_SLICE_BYTES = 256 * 1024; // 256 KB
const TAIL_SLICE_BYTES = 256 * 1024; // 256 KB
const TEXT_PREVIEW_LIMIT = 12000;
const TEXT_READ_MAX_FILE_BYTES = 1 * 1024 * 1024; // 1 MB for script/text inspection

const TEXT_SCRIPT_EXTENSIONS = [
  '.txt',
  '.csv',
  '.json',
  '.xml',
  '.html',
  '.htm',
  '.svg',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.ps1',
  '.psm1',
  '.bat',
  '.cmd',
  '.vbs',
  '.vbe',
  '.wsf',
  '.hta',
  '.py',
  '.sh',
  '.reg',
  '.log',
  '.md',
  '.ini',
  '.cfg',
  '.yaml',
  '.yml',
];

const NON_EXEC_CLAIMED_EXTENSIONS = [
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
  '.gif',
  '.webp',
  '.bmp',
  '.mp3',
  '.mp4',
  '.mov',
  '.avi',
  '.wav',
];

const SUSPICIOUS_INDICATOR_PATTERNS: Array<{
  pattern: RegExp;
  label: string;
  weight: number;
}> = [
  {
    pattern: /CreateRemoteThread/i,
    label: 'CreateRemoteThread (başka sürece kod enjeksiyonu göstergesi)',
    weight: 28,
  },
  {
    pattern: /VirtualAlloc(Ex)?/i,
    label: 'VirtualAlloc / bellek ayırma çağrısı',
    weight: 16,
  },
  {
    pattern: /WriteProcessMemory/i,
    label: 'WriteProcessMemory (süreç belleğine yazma API çağrısı)',
    weight: 26,
  },
  {
    pattern: /NtUnmapViewOfSection/i,
    label: 'NtUnmapViewOfSection (process hollowing göstergesi)',
    weight: 30,
  },
  {
    pattern: /SetWindowsHookEx/i,
    label: 'SetWindowsHookEx (klavye/olay izleme kancası riski)',
    weight: 20,
  },
  {
    pattern: /IsDebuggerPresent/i,
    label: 'IsDebuggerPresent (analiz/hata ayıklama kaçınma tekniği)',
    weight: 12,
  },
  {
    pattern: /(-EncodedCommand|\s-enc\s|FromBase64String)/i,
    label: 'Gizlenmiş / Base64 kodlu komut çalıştırma kalıbı',
    weight: 32,
  },
  {
    pattern: /(Invoke-Expression|\bIEX\s*\(|DownloadString|Net\.WebClient)/i,
    label: 'Uzaktan kod indirme veya dinamik çalıştırma (PowerShell)',
    weight: 34,
  },
  {
    pattern: /(WScript\.Shell|cmd\.exe\s*\/c|powershell\.exe)/i,
    label: 'Sistem kabuğu veya betik motoru tetikleme çağrısı',
    weight: 24,
  },
  {
    pattern: /(schtasks\s*\/create|reg\s+add\s+.*\\Run|CurrentVersion\\Run)/i,
    label: 'Sistemde kalıcılık sağlama (başlangıç/görev zamanlayıcı)',
    weight: 26,
  },
  {
    pattern: /(mimikatz|sekurlsa|lsass\.exe|procdump)/i,
    label: 'Kimlik bilgisi çalma aracı veya LSASS hedefleme izi',
    weight: 42,
  },
  {
    pattern: /(vbaProject\.bin|AutoOpen|Workbook_Open|Document_Open)/i,
    label: 'Otomatik çalışan Office makro bileşeni izi',
    weight: 28,
  },
  {
    pattern: /(eval\s*\(|document\.write\s*\(|unescape\s*\()/i,
    label: 'Dinamik kod değerlendirme / karartılmış betik kalıbı',
    weight: 18,
  },
  {
    pattern: /(ransom|decrypt\s+your\s+files|all\s+your\s+files\s+are\s+encrypted|bitcoin\s+address)/i,
    label: 'Fidye yazılımı (ransomware) metin kalıbı',
    weight: 45,
  },
];

export interface DetectedMagicSignature {
  label: string;
  category: LocalFileForensicReport['detectedCategory'];
  isExecutableBinary: boolean;
}

export function getFileExtension(fileName: string): string {
  const clean = (fileName || '').trim().toLowerCase();
  const lastDot = clean.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === clean.length - 1) return '';
  return clean.slice(lastDot);
}

function startsWithBytes(bytes: Uint8Array, prefix: number[]): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function readAsciiSnippet(bytes: Uint8Array, maxLen = 512): string {
  const end = Math.min(bytes.length, maxLen);
  let out = '';
  for (let i = 0; i < end; i += 1) {
    const code = bytes[i];
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
      out += String.fromCharCode(code);
    }
  }
  return out;
}

export function detectMagicSignature(
  headBytes: Uint8Array,
  extension = ''
): DetectedMagicSignature {
  if (startsWithBytes(headBytes, [0x4d, 0x5a])) {
    return {
      label: 'Windows PE Çalıştırılabilir Dosya (MZ / EXE / DLL)',
      category: 'executable',
      isExecutableBinary: true,
    };
  }
  if (startsWithBytes(headBytes, [0x7f, 0x45, 0x4c, 0x46])) {
    return {
      label: 'Linux ELF Çalıştırılabilir Dosya',
      category: 'executable',
      isExecutableBinary: true,
    };
  }
  if (
    startsWithBytes(headBytes, [0xfe, 0xed, 0xfa, 0xce]) ||
    startsWithBytes(headBytes, [0xfe, 0xed, 0xfa, 0xcf]) ||
    startsWithBytes(headBytes, [0xcf, 0xfa, 0xed, 0xfe]) ||
    startsWithBytes(headBytes, [0xce, 0xfa, 0xed, 0xfe])
  ) {
    return {
      label: 'macOS Mach-O Çalıştırılabilir Dosya',
      category: 'executable',
      isExecutableBinary: true,
    };
  }
  if (startsWithBytes(headBytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) {
    if (extension === '.msi' || extension === '.msp') {
      return {
        label: 'Windows Installer Paketi (MSI)',
        category: 'executable',
        isExecutableBinary: true,
      };
    }
    return {
      label: 'OLE2 Bileşik Belge (DOC/XLS/PPT/MSI)',
      category: 'document',
      isExecutableBinary: false,
    };
  }
  if (startsWithBytes(headBytes, [0x25, 0x50, 0x44, 0x46])) {
    return { label: 'PDF Belgesi', category: 'document', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x50, 0x4b, 0x03, 0x04])) {
    if (['.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm'].includes(extension)) {
      return {
        label: `ZIP Tabanlı Office Belgesi (${extension})`,
        category: 'document',
        isExecutableBinary: false,
      };
    }
    if (extension === '.apk') {
      return {
        label: 'Android Uygulama Paketi (APK)',
        category: 'executable',
        isExecutableBinary: true,
      };
    }
    if (extension === '.jar') {
      return {
        label: 'Java Arşiv/Uygulama Dosyası (JAR)',
        category: 'executable',
        isExecutableBinary: true,
      };
    }
    return { label: 'ZIP Sıkıştırılmış Arşiv', category: 'archive', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) {
    return { label: 'RAR Sıkıştırılmış Arşiv', category: 'archive', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) {
    return { label: '7-Zip Arşivi', category: 'archive', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x1f, 0x8b])) {
    return { label: 'GZIP Sıkıştırılmış Dosya', category: 'archive', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x89, 0x50, 0x4e, 0x47])) {
    return { label: 'PNG Görseli', category: 'media', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0xff, 0xd8, 0xff])) {
    return { label: 'JPEG Görseli', category: 'media', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x47, 0x49, 0x46, 0x38])) {
    return { label: 'GIF Görseli', category: 'media', isExecutableBinary: false };
  }
  if (startsWithBytes(headBytes, [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65])) {
    return { label: 'SQLite Veritabanı', category: 'binary', isExecutableBinary: false };
  }

  // Check ISO signature at offset 32769 (CD001)
  if (
    headBytes.length > 32774 &&
    headBytes[32769] === 0x43 &&
    headBytes[32770] === 0x44 &&
    headBytes[32771] === 0x30 &&
    headBytes[32772] === 0x30 &&
    headBytes[32773] === 0x31
  ) {
    return { label: 'ISO Disk İmajı', category: 'archive', isExecutableBinary: false };
  }

  const headText = readAsciiSnippet(headBytes, 256).trimStart();
  if (headText.startsWith('#!')) {
    return { label: 'Çalıştırılabilir Betik (Shebang)', category: 'script', isExecutableBinary: false };
  }
  if (/^<!doctype\s+html|^<html/i.test(headText)) {
    return { label: 'HTML Web Dosyası', category: 'script', isExecutableBinary: false };
  }
  if (/^<\?xml|^<svg/i.test(headText)) {
    return { label: 'XML / SVG Belgesi', category: 'text', isExecutableBinary: false };
  }
  if (['.ps1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.wsf', '.py', '.sh'].includes(extension)) {
    return { label: `Kaynak Kod / Betik (${extension})`, category: 'script', isExecutableBinary: false };
  }
  if (TEXT_SCRIPT_EXTENSIONS.includes(extension)) {
    return { label: `Metin / Veri Dosyası (${extension})`, category: 'text', isExecutableBinary: false };
  }
  if (extension === '.exe' || extension === '.dll' || extension === '.sys') {
    return {
      label: `Çalıştırılabilir Uzantılı İkili Dosya (${extension})`,
      category: 'executable',
      isExecutableBinary: true,
    };
  }

  return { label: 'Genel İkili Dosya (Binary)', category: 'binary', isExecutableBinary: false };
}

export function calculateShannonEntropy(bytes: Uint8Array): number {
  if (!bytes || bytes.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i += 1) {
    freq[bytes[i]] += 1;
  }
  let entropy = 0;
  const total = bytes.length;
  for (let i = 0; i < 256; i += 1) {
    const count = freq[i];
    if (count === 0) continue;
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

function extractReadableStrings(bytes: Uint8Array, maxChars = 120000): string {
  const parts: string[] = [];
  let current = '';
  let totalLen = 0;

  // ASCII printable runs (>= 5 chars)
  for (let i = 0; i < bytes.length && totalLen < maxChars; i += 1) {
    const b = bytes[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) {
      current += String.fromCharCode(b);
    } else {
      if (current.length >= 5) {
        parts.push(current);
        totalLen += current.length + 1;
      }
      current = '';
    }
  }
  if (current.length >= 5 && totalLen < maxChars) {
    parts.push(current);
    totalLen += current.length + 1;
  }

  // Basic UTF-16LE ASCII runs (common inside Windows PE .exe/.dll files)
  current = '';
  for (let i = 0; i + 1 < bytes.length && totalLen < maxChars; i += 2) {
    const lo = bytes[i];
    const hi = bytes[i + 1];
    if (hi === 0 && lo >= 32 && lo <= 126) {
      current += String.fromCharCode(lo);
    } else {
      if (current.length >= 6) {
        parts.push(current);
        totalLen += current.length + 1;
      }
      current = '';
    }
  }
  if (current.length >= 6 && totalLen < maxChars) {
    parts.push(current);
  }

  return parts.join('\n');
}

function combineSamples(head: Uint8Array, mid?: Uint8Array, tail?: Uint8Array): Uint8Array {
  const total = head.length + (mid?.length || 0) + (tail?.length || 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  merged.set(head, offset);
  offset += head.length;
  if (mid && mid.length > 0) {
    merged.set(mid, offset);
    offset += mid.length;
  }
  if (tail && tail.length > 0) {
    merged.set(tail, offset);
  }
  return merged;
}

export interface BinarySampleInput {
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  headBytes: Uint8Array;
  midBytes?: Uint8Array;
  tailBytes?: Uint8Array;
  sha256: string;
  hashMode: 'full' | 'sampled';
  textPreview?: string;
}

export function analyzeBinaryBufferSample(input: BinarySampleInput): LocalFileForensicReport {
  const safeName = truncateText(input.fileName || 'isimsiz_dosya', 260);
  const extension = getFileExtension(safeName);
  const sig = detectMagicSignature(input.headBytes, extension);
  const extCheck = inspectAttachmentFilename(safeName);
  const dangerousExtension = DANGEROUS_EXTENSIONS.includes(extension);
  const isArchiveExt = ARCHIVE_EXTENSIONS.includes(extension);

  const sampleCombined = combineSamples(input.headBytes, input.midBytes, input.tailBytes);
  const entropy = calculateShannonEntropy(sampleCombined);
  const isPackedLikely =
    (sig.category === 'executable' || dangerousExtension) &&
    input.headBytes.length >= 1024 &&
    entropy >= 7.3;

  const extensionSpoofed =
    sig.isExecutableBinary && NON_EXEC_CLAIMED_EXTENSIONS.includes(extension);

  const readableStrings = `${extractReadableStrings(sampleCombined)}\n${input.textPreview || ''}`;
  const urls = extractUrls(readableStrings).slice(0, 12);

  let score = 0;
  const findings: string[] = [];
  const suspiciousIndicators: string[] = [];
  const recommendations: string[] = [];

  if (extensionSpoofed) {
    score += 78;
    findings.push(
      `Kritik uzantı sahteciliği: Dosya "${extension}" uzantısına sahip olmasına rağmen gerçek imzası çalıştırılabilir program (${sig.label}).`
    );
  }

  if (extCheck.doubleExt) {
    score += 65;
    findings.push(
      extCheck.reason || `Gizlenmiş çift uzantılı çalıştırılabilir dosya tespit edildi: "${safeName}".`
    );
  } else if (dangerousExtension) {
    score += sig.isExecutableBinary ? 32 : 28;
    findings.push(
      `Çalıştırılabilir veya betik uzantısı algılandı (${extension}). Güvenilmeyen kaynaklardan gelen bu tür dosyalar zararlı yazılım taşıyabilir.`
    );
  }

  if (sig.isExecutableBinary && !dangerousExtension && !extensionSpoofed) {
    score += 35;
    findings.push(`Dosya başlığında çalıştırılabilir ikili imza tespit edildi: ${sig.label}.`);
  }

  if (isPackedLikely) {
    score += 22;
    findings.push(
      `Yüksek entropi (${entropy.toFixed(2)} / 8.00) algılandı. Çalıştırılabilir dosya sıkıştırılmış (packed) veya şifrelenmiş olabilir.`
    );
  }

  if (isArchiveExt && input.fileSizeBytes >= 50 * 1024 * 1024) {
    score += 8;
    findings.push(
      `Büyük boyutlu arşiv dosyası (${formatBytes(input.fileSizeBytes)}). Arşiv içindeki dosyaların tamamı açılmadan önce ayrıca taranmalıdır.`
    );
  }

  // Match known suspicious API / script indicators
  let indicatorBonus = 0;
  for (const ind of SUSPICIOUS_INDICATOR_PATTERNS) {
    if (ind.pattern.test(readableStrings)) {
      suspiciousIndicators.push(ind.label);
      indicatorBonus += ind.weight;
    }
  }
  if (suspiciousIndicators.length > 0) {
    score += Math.min(60, indicatorBonus);
    findings.push(
      `İkili/metin örneklerinde ${suspiciousIndicators.length} şüpheli API veya komut göstergesi bulundu: ${suspiciousIndicators.slice(0, 3).join('; ')}.`
    );
  }

  // Raw IP or risky URLs inside binary/script strings
  const hasRawIpUrl = urls.some((u) => {
    try {
      const host = new URL(u).hostname;
      return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    } catch {
      return false;
    }
  });
  if (hasRawIpUrl) {
    score += 24;
    findings.push('Dosya içeriğinde doğrudan IP adresine yönlendiren şüpheli bağlantı tespit edildi.');
  }

  const normalizedScore = Math.min(100, Math.max(0, Math.round(score)));
  const riskLevel: SeverityLevel =
    normalizedScore >= 60 ? 'malicious' : normalizedScore >= 25 ? 'suspicious' : 'safe';

  let verdict = 'Statik imza ve yapı taramasında belirgin bir tehdit göstergesi saptanmadı.';
  if (riskLevel === 'malicious') {
    verdict = `Yüksek tehdit riski (%${normalizedScore}): Dosyayı çalıştırmayın ve izole ortamda doğrulamadan açmayın.`;
    recommendations.push('Bu dosyayı kesinlikle çift tıklayarak çalıştırmayın veya yönetici izni vermeyin.');
    recommendations.push('Şüpheli bir e-postadan veya bilinmeyen kaynaktan geldiyse cihazınızdan silin.');
    recommendations.push('Gerekirse SHA-256 parmak izini VirusTotal veya kurumsal EDR çözümünüzle karşılaştırın.');
  } else if (riskLevel === 'suspicious') {
    verdict = `Dikkatli olunması gereken dosya (%${normalizedScore}): Çalıştırmadan veya açmadan önce kaynağını doğrulayın.`;
    recommendations.push('Dosyanın dijital imzasını (Authenticode) ve gönderici kaynağını kontrol edin.');
    recommendations.push('Yüksek riskli işlemlerde önce sanal makine / korumalı alan (sandbox) kullanın.');
  } else {
    recommendations.push('Dosyayı yalnızca güvendiğiniz kaynaklardan aldıysanız açın.');
    if (input.hashMode === 'sampled') {
      recommendations.push(
        'Dosya boyutu çok büyük olduğu için parça bazlı imza ve çoklu bölüm parmak izi taraması uygulandı.'
      );
    }
  }

  return {
    fileName: safeName,
    extension: extension || '(uzantısız)',
    mimeType: input.mimeType || 'application/octet-stream',
    fileSizeBytes: input.fileSizeBytes,
    detectedType: sig.label,
    detectedCategory: sig.category,
    sha256: input.sha256,
    hashMode: input.hashMode,
    entropy,
    isPackedLikely,
    extensionSpoofed,
    doubleExtension: Boolean(extCheck.doubleExt),
    dangerousExtension,
    suspiciousIndicators: suspiciousIndicators.slice(0, 12),
    extractedUrls: urls,
    textPreview: truncateText(input.textPreview || '', TEXT_PREVIEW_LIMIT),
    heuristicRiskScore: normalizedScore,
    heuristicRiskLevel: riskLevel,
    verdict,
    findings: findings.slice(0, 12),
    recommendations: recommendations.slice(0, 6),
  };
}

function bufferToHex(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function computeFileFingerprint(
  file: File,
  onProgress?: (pct: number) => void
): Promise<{ sha256: string; hashMode: 'full' | 'sampled' }> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    return { sha256: 'Tarayıcı WebCrypto desteklemiyor', hashMode: 'sampled' };
  }

  if (file.size <= MAX_FULL_HASH_BYTES) {
    onProgress?.(25);
    const fullBuffer = await file.arrayBuffer();
    onProgress?.(60);
    const digest = await crypto.subtle.digest('SHA-256', fullBuffer);
    onProgress?.(80);
    return { sha256: bufferToHex(digest), hashMode: 'full' };
  }

  // Multi-slice fast fingerprint for huge files (up to 10 GB) without exhausting memory
  const sliceSize = 2 * 1024 * 1024; // 2 MB per anchor slice
  const offsets = [
    0,
    Math.floor(file.size * 0.25),
    Math.floor(file.size * 0.5),
    Math.floor(file.size * 0.75),
    Math.max(0, file.size - sliceSize),
  ];

  const chunks: Uint8Array[] = [];
  const encoder = new TextEncoder();
  chunks.push(encoder.encode(`size:${file.size}:`));

  for (let i = 0; i < offsets.length; i += 1) {
    const start = Math.max(0, Math.min(file.size, offsets[i]));
    const end = Math.min(file.size, start + sliceSize);
    const arr = new Uint8Array(await file.slice(start, end).arrayBuffer());
    chunks.push(arr);
    onProgress?.(20 + Math.round(((i + 1) / offsets.length) * 55));
  }

  const totalLen = chunks.reduce((sum, c) => sum + c.length, 0);
  const combined = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    combined.set(c, pos);
    pos += c.length;
  }

  const digest = await crypto.subtle.digest('SHA-256', combined);
  onProgress?.(82);
  return { sha256: bufferToHex(digest), hashMode: 'sampled' };
}

export async function inspectFileLocally(
  file: File,
  onProgress?: (pct: number) => void
): Promise<LocalFileForensicReport> {
  if (file.size > MAX_ANY_FILE_BYTES) {
    throw new Error('Dosya boyutu en fazla 10 GB olabilir.');
  }

  onProgress?.(5);
  const headBytes = new Uint8Array(await file.slice(0, Math.min(file.size, HEAD_SLICE_BYTES)).arrayBuffer());

  let midBytes: Uint8Array | undefined;
  if (file.size > HEAD_SLICE_BYTES * 2) {
    const midStart = Math.floor(file.size / 2 - MID_SLICE_BYTES / 2);
    midBytes = new Uint8Array(
      await file.slice(Math.max(0, midStart), Math.min(file.size, midStart + MID_SLICE_BYTES)).arrayBuffer()
    );
  }

  let tailBytes: Uint8Array | undefined;
  if (file.size > HEAD_SLICE_BYTES) {
    const tailStart = Math.max(0, file.size - TAIL_SLICE_BYTES);
    tailBytes = new Uint8Array(await file.slice(tailStart, file.size).arrayBuffer());
  }

  onProgress?.(18);
  const { sha256, hashMode } = await computeFileFingerprint(file, onProgress);

  const ext = getFileExtension(file.name);
  let textPreview = '';
  if (
    file.size <= TEXT_READ_MAX_FILE_BYTES &&
    TEXT_SCRIPT_EXTENSIONS.includes(ext)
  ) {
    try {
      const sampleText = await file.slice(0, Math.min(file.size, TEXT_PREVIEW_LIMIT)).text();
      textPreview = sampleText;
    } catch {
      textPreview = '';
    }
  }

  onProgress?.(95);
  const report = analyzeBinaryBufferSample({
    fileName: file.name,
    mimeType: file.type || 'application/octet-stream',
    fileSizeBytes: file.size,
    headBytes,
    midBytes,
    tailBytes,
    sha256,
    hashMode,
    textPreview,
  });

  onProgress?.(100);
  return report;
}

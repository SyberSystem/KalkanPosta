import type {
  DocumentAnalysisRecord,
  GmailScannedMessage,
  SeverityLevel,
  ThreatRecord,
} from '../types';

export type AnalyticsSource = 'all' | 'gmail' | 'documents';

export interface RiskDistributionItem {
  key: SeverityLevel;
  name: string;
  count: number;
  percentage: number;
  color: string;
}

export interface ThreatCategoryItem {
  category: string;
  count: number;
  color: string;
}

export interface ScoreBucketItem {
  range: string;
  count: number;
  color: string;
}

const SEVERITY_META: Record<SeverityLevel, { name: string; color: string }> = {
  safe: { name: 'Güvenli', color: '#059669' },
  suspicious: { name: 'Şüpheli', color: '#D97706' },
  malicious: { name: 'Kritik Tehdit', color: '#DC2626' },
};

export function classifyThreatReason(reason: string): { category: string; color: string } {
  const text = (reason || '').replace(/İ/g, 'i').toLowerCase();

  if (/(çift uzant|dosya uzant|çalıştırılabilir|makro|arşiv eki|\.exe|\.ps1|\.bat|\.docm|\.xlsm|\.zip|\.rar)/.test(text)) {
    return { category: 'Riskli Ek Dosya', color: '#DC2626' };
  }
  if (/(spf|dkim|dmarc|yanıt adresi|reply-to|taklit alan|farklı alan ad|gönderici)/.test(text)) {
    return { category: 'Gönderici Taklidi', color: '#7C3AED' };
  }
  if (/(bağlantı|url|ip adres|punycode|kısaltılmış|http|yönlendirme|web)/.test(text)) {
    return { category: 'Şüpheli Bağlantı', color: '#D97706' };
  }
  if (/(şifre|hesab|askıya|ödeme|havale|iban|kart|icra|vergi|ödül|oltalama|kimlik avı|acil|doğrula)/.test(text)) {
    return { category: 'Kimlik Avı', color: '#1D4ED8' };
  }
  return { category: 'Diğer Bulgular', color: '#64748B' };
}

function mergeUniqueGmailItems(
  messages: GmailScannedMessage[],
  threats: ThreatRecord[]
): Array<{ severity: SeverityLevel; score: number; reasons: string[] }> {
  const byId = new Map<string, { severity: SeverityLevel; score: number; reasons: string[] }>();

  for (const t of threats) {
    byId.set(t.gmailMessageId, {
      severity: t.severity,
      score: t.riskScore,
      reasons: Array.isArray(t.reasons) ? t.reasons : [],
    });
  }

  for (const m of messages) {
    const severity = m.deepAnalysis?.severity ?? m.assessment.severity;
    const score = m.deepAnalysis?.riskScore ?? m.assessment.riskScore;
    const reasons = [
      ...m.assessment.reasons,
      ...(m.deepAnalysis?.threats || []),
    ];
    byId.set(m.id, {
      severity,
      score,
      reasons: Array.from(new Set(reasons)),
    });
  }

  return Array.from(byId.values());
}

export function buildRiskDistributionData(
  messages: GmailScannedMessage[],
  threats: ThreatRecord[],
  docHistory: DocumentAnalysisRecord[],
  source: AnalyticsSource = 'all'
): { items: RiskDistributionItem[]; total: number } {
  const counts: Record<SeverityLevel, number> = {
    safe: 0,
    suspicious: 0,
    malicious: 0,
  };

  if (source === 'all' || source === 'gmail') {
    for (const item of mergeUniqueGmailItems(messages, threats)) {
      counts[item.severity] += 1;
    }
  }

  if (source === 'all' || source === 'documents') {
    for (const doc of docHistory) {
      counts[doc.riskLevel] += 1;
    }
  }

  const total = counts.safe + counts.suspicious + counts.malicious;
  const order: SeverityLevel[] = ['safe', 'suspicious', 'malicious'];

  const items: RiskDistributionItem[] = order.map((key) => ({
    key,
    name: SEVERITY_META[key].name,
    count: counts[key],
    percentage: total > 0 ? Math.round((counts[key] / total) * 100) : 0,
    color: SEVERITY_META[key].color,
  }));

  return { items, total };
}

export function buildThreatCategoryData(
  messages: GmailScannedMessage[],
  threats: ThreatRecord[],
  docHistory: DocumentAnalysisRecord[],
  source: AnalyticsSource = 'all'
): ThreatCategoryItem[] {
  const categoryMap = new Map<string, { count: number; color: string }>();

  const bump = (category: string, color: string) => {
    const prev = categoryMap.get(category);
    if (prev) {
      prev.count += 1;
    } else {
      categoryMap.set(category, { count: 1, color });
    }
  };

  if (source === 'all' || source === 'gmail') {
    for (const item of mergeUniqueGmailItems(messages, threats)) {
      for (const reason of item.reasons) {
        const classified = classifyThreatReason(reason);
        bump(classified.category, classified.color);
      }
    }
  }

  if (source === 'all' || source === 'documents') {
    for (const doc of docHistory) {
      if (doc.riskLevel === 'safe' && doc.findings.length === 0) continue;
      if (doc.findings.length === 0) {
        bump('Belge Riski', '#0F766E');
      } else {
        for (const finding of doc.findings) {
          const classified = classifyThreatReason(finding);
          if (classified.category === 'Diğer Bulgular') {
            bump('Belge Riski', '#0F766E');
          } else {
            bump(classified.category, classified.color);
          }
        }
      }
    }
  }

  return Array.from(categoryMap.entries())
    .map(([category, info]) => ({
      category,
      count: info.count,
      color: info.color,
    }))
    .sort((a, b) => b.count - a.count);
}

export function buildScoreBuckets(
  messages: GmailScannedMessage[],
  threats: ThreatRecord[],
  docHistory: DocumentAnalysisRecord[],
  source: AnalyticsSource = 'all'
): ScoreBucketItem[] {
  const buckets: ScoreBucketItem[] = [
    { range: '0–24', count: 0, color: '#059669' },
    { range: '25–59', count: 0, color: '#D97706' },
    { range: '60–79', count: 0, color: '#EA580C' },
    { range: '80–100', count: 0, color: '#DC2626' },
  ];

  const scores: number[] = [];
  if (source === 'all' || source === 'gmail') {
    for (const item of mergeUniqueGmailItems(messages, threats)) {
      scores.push(item.score);
    }
  }
  if (source === 'all' || source === 'documents') {
    for (const doc of docHistory) {
      scores.push(doc.riskScore);
    }
  }

  for (const raw of scores) {
    const score = Math.min(100, Math.max(0, raw));
    if (score < 25) buckets[0].count += 1;
    else if (score < 60) buckets[1].count += 1;
    else if (score < 80) buckets[2].count += 1;
    else buckets[3].count += 1;
  }

  return buckets;
}

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildRiskDistributionData,
  buildScoreBuckets,
  buildThreatCategoryData,
  classifyThreatReason,
} from './analytics';
import type { DocumentAnalysisRecord, GmailScannedMessage, ThreatRecord } from '../types';

const sampleMessages: GmailScannedMessage[] = [
  {
    id: 'msg-1',
    threadId: 't1',
    subject: 'Normal Mail',
    sender: 'a@sirket.com',
    replyTo: '',
    receivedAt: '2026-12-25T10:00:00Z',
    snippet: 'Merhaba',
    labelIds: ['INBOX'],
    attachments: [],
    bodyPreview: 'Merhaba',
    authResults: 'spf=pass',
    assessment: {
      riskScore: 5,
      severity: 'safe',
      reasons: [],
      summary: 'Güvenli',
      recommendedAction: 'allow',
      detectedUrls: [],
      suspiciousAttachments: [],
    },
  },
  {
    id: 'msg-2',
    threadId: 't2',
    subject: 'Acil Şifre Sıfırlama',
    sender: 'destek@sahte.xyz',
    replyTo: 'baska@alan.top',
    receivedAt: '2026-12-25T11:00:00Z',
    snippet: 'Şifrenizi doğrulayın',
    labelIds: ['INBOX'],
    attachments: [],
    bodyPreview: 'Şifrenizi doğrulayın http://198.51.100.1',
    authResults: 'spf=fail',
    assessment: {
      riskScore: 88,
      severity: 'malicious',
      reasons: [
        'Şifre sıfırlama veya kimlik doğrulama talebi içeriyor.',
        'Gönderici SPF doğrulaması başarısız oldu.',
        'Doğrudan IP adresine yönlendiren şüpheli bağlantı tespit edildi.',
      ],
      summary: 'Kritik tehdit',
      recommendedAction: 'trash',
      detectedUrls: ['http://198.51.100.1'],
      suspiciousAttachments: [],
    },
  },
];

const sampleThreats: ThreatRecord[] = [
  {
    ownerId: 'u1',
    gmailMessageId: 'msg-2', // duplicate ID with sampleMessages - should deduplicate!
    subject: 'Acil Şifre Sıfırlama',
    sender: 'destek@sahte.xyz',
    receivedAt: '2026-12-25T11:00:00Z',
    riskScore: 88,
    severity: 'malicious',
    action: 'quarantined',
    summary: 'Kritik tehdit',
    reasons: ['Şifre sıfırlama veya kimlik doğrulama talebi içeriyor.'],
    attachmentNames: [],
  },
  {
    ownerId: 'u1',
    gmailMessageId: 'msg-3',
    subject: 'Fatura Eki',
    sender: 'x@domain.com',
    receivedAt: '2026-12-24T09:00:00Z',
    riskScore: 68,
    severity: 'malicious',
    action: 'trashed',
    summary: 'Riskli ek',
    reasons: ['Gizlenmiş çift uzantılı çalıştırılabilir dosya tespit edildi: "fatura.pdf.exe".'],
    attachmentNames: ['fatura.pdf.exe'],
  },
];

const sampleDocs: DocumentAnalysisRecord[] = [
  {
    ownerId: 'u1',
    fileName: 'sozlesme.pdf',
    mimeType: 'application/pdf',
    fileSizeBytes: 50000,
    riskScore: 42,
    riskLevel: 'suspicious',
    summary: 'Özet',
    verdict: 'İnceleme gerekli',
    findings: ['Belgede tutarsız ödeme ibaresi görüldü.'],
  },
];

test('deduplicates gmail messages against threat records and computes risk distribution', () => {
  const result = buildRiskDistributionData(sampleMessages, sampleThreats, sampleDocs, 'all');
  assert.equal(result.total, 4); // msg-1 (safe), msg-2 (malicious), msg-3 (malicious), doc (suspicious)
  assert.equal(result.items.find((i) => i.key === 'safe')?.count, 1);
  assert.equal(result.items.find((i) => i.key === 'suspicious')?.count, 1);
  assert.equal(result.items.find((i) => i.key === 'malicious')?.count, 2);
});

test('classifies threat reasons into Turkish security categories', () => {
  assert.equal(classifyThreatReason('Çift uzantılı çalıştırılabilir dosya (.exe)').category, 'Riskli Ek Dosya');
  assert.equal(classifyThreatReason('Gönderici SPF doğrulaması başarısız').category, 'Gönderici Taklidi');
  assert.equal(classifyThreatReason('IP adresine yönlendiren bağlantı').category, 'Şüpheli Bağlantı');
  assert.equal(classifyThreatReason('Şifre sıfırlama talebi').category, 'Kimlik Avı');
  assert.equal(classifyThreatReason('İBAN değişikliği bildirimi').category, 'Kimlik Avı');

  const cats = buildThreatCategoryData(sampleMessages, sampleThreats, sampleDocs, 'all');
  assert.ok(cats.length >= 4);
  assert.ok(cats.some((c) => c.category === 'Riskli Ek Dosya' && c.count === 1));
  // 1 from msg-2 (deduplicated against sampleThreats) + 1 from sampleDocs ('ödeme' finding) = 2
  assert.ok(cats.some((c) => c.category === 'Kimlik Avı' && c.count === 2));
});

test('buckets risk scores cleanly across ranges and filters by source', () => {
  const allBuckets = buildScoreBuckets(sampleMessages, sampleThreats, sampleDocs, 'all');
  assert.deepEqual(
    allBuckets.map((b) => b.count),
    [1, 1, 1, 1]
  );

  const docOnly = buildRiskDistributionData(sampleMessages, sampleThreats, sampleDocs, 'documents');
  assert.equal(docOnly.total, 1);
  assert.equal(docOnly.items.find((i) => i.key === 'suspicious')?.count, 1);
});

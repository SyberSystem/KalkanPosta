import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeMessageHeuristics,
  extractUrls,
  formatBytes,
  getMimeTypeForDocument,
  inspectAttachmentFilename,
  isValidGmailId,
  parseEmailDomain,
  sanitizeFirestoreId,
} from './threatEngine';

test('clean normal email scores as safe', () => {
  const result = analyzeMessageHeuristics({
    subject: 'Haftalık Proje Toplantısı Notları',
    sender: 'Ayşe Yılmaz <ayse@sirket.com.tr>',
    replyTo: 'ayse@sirket.com.tr',
    snippet: 'Merhaba, bugünkü toplantıda aldığımız kararları ekteki PDF dosyasında paylaşıyorum.',
    bodyText: 'Merhaba, haftaya Salı 10:00 toplantımızda görüşmek üzere. https://sirket.com.tr/notlar',
    authResults: 'mx.google.com; spf=pass; dkim=pass; dmarc=pass',
    attachments: [
      {
        attachmentId: 'att1',
        filename: 'toplanti_notlari.pdf',
        mimeType: 'application/pdf',
        size: 145000,
      },
    ],
  });

  assert.equal(result.severity, 'safe');
  assert.equal(result.recommendedAction, 'allow');
  assert.ok(result.riskScore < 25);
});

test('double extension executable attachment triggers malicious verdict', () => {
  const check = inspectAttachmentFilename('fatura_2026.pdf.exe');
  assert.equal(check.suspicious, true);
  assert.equal(check.doubleExt, true);

  const result = analyzeMessageHeuristics({
    subject: 'Ödeme Faturanız Ekte',
    sender: 'Muhasebe <bilgi@bilinmeyen-domain.xyz>',
    snippet: 'Lütfen ekteki dosyayı açınız.',
    attachments: [
      {
        attachmentId: 'att2',
        filename: 'fatura_2026.pdf.exe',
        mimeType: 'application/octet-stream',
        size: 84000,
      },
    ],
  });

  assert.equal(result.severity, 'malicious');
  assert.equal(result.recommendedAction, 'trash');
  assert.ok(result.riskScore >= 60);
  assert.deepEqual(result.suspiciousAttachments, ['fatura_2026.pdf.exe']);
});

test('Turkish phishing urgency with spoofing and IP link scores malicious', () => {
  const result = analyzeMessageHeuristics({
    subject: 'ACİL: Hesabınız askıya alınacak - şifrenizi doğrulayın',
    sender: 'Güvenlik <guvenlik@banka.com.tr>',
    replyTo: 'destek@sahte-alan.top',
    snippet: 'Hesabınız askıya alınacak, giriş yapmak için tıklayın http://192.0.2.10/login',
    authResults: 'spf=fail; dkim=fail; dmarc=fail',
    attachments: [],
  });

  assert.equal(result.severity, 'malicious');
  assert.ok(result.riskScore >= 80);
  assert.ok(result.reasons.length >= 4);
});

test('respects disabled policy flags during scan', () => {
  const result = analyzeMessageHeuristics(
    {
      subject: 'Acil şifrenizi sıfırlayın',
      sender: 'a@example.com',
      replyTo: 'b@other.net',
      snippet: 'http://198.51.100.5/verify',
      attachments: [
        {
          attachmentId: 'att3',
          filename: 'script.ps1',
          mimeType: 'text/plain',
          size: 512,
        },
      ],
    },
    {
      autoScanAttachments: false,
      phishingShield: false,
      linkInspector: false,
      blockDangerousExtensions: false,
    }
  );

  assert.equal(result.severity, 'safe');
  assert.equal(result.riskScore, 0);
  assert.equal(result.reasons.length, 0);
});

test('utility helpers parse domains, urls, mime types, sizes and safe IDs', () => {
  assert.equal(parseEmailDomain('Destek <info@ornek.com.tr>'), 'ornek.com.tr');
  assert.equal(parseEmailDomain('plain@example.com'), 'example.com');
  assert.deepEqual(extractUrls('Linkler: https://a.com, http://b.net/x.'), [
    'https://a.com',
    'http://b.net/x',
  ]);
  assert.equal(sanitizeFirestoreId('msg/bad$id..123'), 'msg_bad_id_123');
  assert.equal(isValidGmailId('18f9abc_123-xyz'), true);
  assert.equal(isValidGmailId('../hack'), false);
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(getMimeTypeForDocument('rapor.pdf'), 'application/pdf');
  assert.equal(
    getMimeTypeForDocument('tablo.xlsx'),
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
  );
  assert.equal(
    getMimeTypeForDocument('sunum.pptx'),
    'application/vnd.openxmlformats-officedocument.presentationml.presentation'
  );
  assert.equal(
    getMimeTypeForDocument('belge.docx'),
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  );
  assert.equal(getMimeTypeForDocument('virus.exe'), null);
});

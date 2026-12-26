import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeDiscordAccountAndGuilds,
  analyzeExternalMessageRisk,
  parseWhatsAppExport,
} from './externalAppShield';

test('detects Discord fake Nitro and lookalike domain phishing', () => {
  const res = analyzeExternalMessageRisk({
    platform: 'discord',
    sender: 'giftbot#0001',
    text: 'Free Nitro gift for you! Claim now at https://discrod-nitro.gift/claim',
  });
  assert.equal(res.severity, 'malicious');
  assert.ok(res.riskScore >= 60);
  assert.ok(res.reasons.some((r) => r.includes('Nitro')));
});

test('detects WhatsApp 6-digit OTP hijacking and fake PTT cargo scam', () => {
  const otp = analyzeExternalMessageRisk({
    platform: 'whatsapp',
    sender: '+90 555 000 11 22',
    text: 'Merhaba yanlışlıkla sana 6 haneli kod gönderdim, hemen paylaşır mısın?',
  });
  assert.ok(otp.riskScore >= 50);
  assert.ok(otp.reasons.some((r) => r.includes('6 haneli') || r.includes('OTP')));

  const apk = analyzeExternalMessageRisk({
    platform: 'whatsapp',
    sender: 'Kargo',
    text: 'PTT kargo teslim edilemedi, uygulamayı indirin: http://185.20.1.9/kargo.apk',
    fileName: 'kargo_takip.apk',
  });
  assert.equal(apk.severity, 'malicious');
});

test('detects Instagram copyright phishing and Telegram crypto seed phrase lure', () => {
  const ig = analyzeExternalMessageRisk({
    platform: 'instagram',
    text: 'Telif hakkı ihlali nedeniyle hesabınız 24 saat içinde kapatılacaktır: https://bit.ly/ig-appeal',
  });
  assert.ok(ig.severity !== 'safe');

  const tg = analyzeExternalMessageRisk({
    platform: 'telegram',
    text: 'Guaranteed 100x crypto pump signal group! Share seed phrase to verify wallet.',
  });
  assert.ok(tg.severity !== 'safe');
});

test('parses exported WhatsApp .txt chat log and flags risky lines', () => {
  const sampleExport = [
    '25.12.2026 10:15 - Mesajlar ve aramalar uçtan uca şifrelidir.',
    '25.12.2026 10:16 - Ayşe: Günaydın, toplantı saat 14:00 te.',
    '25.12.2026 10:18 - Bilinmeyen: Yanlışlıkla 6 haneli kod gitti, bana gönderir misin?',
    '[25.12.2026 10:20:05] Kargo Bilgi: Kargonuz teslim edilemedi http://192.168.1.50/kargo.apk',
  ].join('\n');

  const audit = parseWhatsAppExport(sampleExport);
  assert.equal(audit.totalMessages, 3);
  assert.equal(audit.safeCount, 1);
  assert.ok(audit.maliciousCount + audit.suspiciousCount === 2);
  assert.equal(audit.flaggedMessages.length, 2);
});

test('audits Discord account MFA/verification and flags risky servers', () => {
  const report = analyzeDiscordAccountAndGuilds(
    {
      id: '123456',
      username: 'testuser',
      verified: false,
      mfa_enabled: false,
    },
    [
      { id: '1', name: 'Arkadaş Grubu', owner: false, permissions: '0' },
      { id: '2', name: 'FREE NITRO & STEAM CHEAT \u202Etxt.exe', owner: true, permissions: '8' },
    ],
  );
  assert.equal(report.accountSeverity, 'malicious');
  assert.ok(report.accountFindings.some((f) => f.includes('2FA')));
  assert.equal(report.guilds[0].severity, 'malicious');
  assert.equal(report.guilds[1].severity, 'safe');
});

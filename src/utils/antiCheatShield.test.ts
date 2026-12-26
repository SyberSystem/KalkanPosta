import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeCalendarEventRisk,
  analyzeDriveFileRisk,
  checkSendersAgainstContacts,
  computeShieldIntegrity,
  detectEvasionTactics,
} from './antiCheatShield';
import type { GmailScannedMessage, SecurityConfig } from '../types';

test('detects RLO unicode spoofing, zero-width obfuscation, and Cyrillic homographs', () => {
  const rlo = detectEvasionTactics('fatura\u202Efdp.exe');
  assert.equal(rlo.hasBidiOverride, true);
  assert.ok(rlo.bonusScore >= 60);

  const homograph = detectEvasionTactics('pаypal.com'); // contains Cyrillic 'а'
  assert.equal(homograph.hasHomographMix, true);

  const zw = detectEvasionTactics('gi\u200Briş yap');
  assert.equal(zw.hasZeroWidth, true);
});

test('flags risky executable and publicly shared sensitive Google Drive files', () => {
  const execFile = analyzeDriveFileRisk({
    id: 'd1',
    name: 'fatura.pdf.exe',
    mimeType: 'application/x-msdownload',
    size: 55000,
    sharedWithAnyone: true,
  });
  assert.equal(execFile.severity, 'malicious');
  assert.ok(execFile.riskScore >= 80);

  const cleanDoc = analyzeDriveFileRisk({
    id: 'd2',
    name: '2026_Toplanti_Notlari.pdf',
    mimeType: 'application/pdf',
    size: 120000,
    sharedWithAnyone: false,
  });
  assert.equal(cleanDoc.severity, 'safe');
});

test('detects phishing and spam links inside Google Calendar invitations', () => {
  const badEvent = analyzeCalendarEventRisk({
    id: 'c1',
    summary: 'Ücretsiz Bitcoin Airdrop Ödül Kazandınız',
    description: 'Şifrenizi doğrulayın: http://198.51.100.8/claim',
    attendeeCount: 45,
  });
  assert.equal(badEvent.severity, 'malicious');
  assert.ok(badEvent.reasons.length >= 2);

  const safeEvent = analyzeCalendarEventRisk({
    id: 'c2',
    summary: 'Haftalık Ekip Toplantısı',
    description: 'Gündem maddelerini görüşeceğiz.',
    attendeeCount: 5,
  });
  assert.equal(safeEvent.severity, 'safe');
});

test('flags sender impersonation when Gmail display name matches trusted Google Contact with wrong email', () => {
  const messages: GmailScannedMessage[] = [
    {
      id: 'm1',
      threadId: 't1',
      subject: 'Acil EFT talebi',
      sender: 'Ahmet Kaya <ahmet.sahte@dolandirici.xyz>',
      replyTo: '',
      receivedAt: '2026-12-25T10:00:00Z',
      snippet: '',
      labelIds: ['INBOX'],
      attachments: [],
      bodyPreview: '',
      authResults: '',
      assessment: {
        riskScore: 40,
        severity: 'suspicious',
        reasons: [],
        summary: '',
        recommendedAction: 'quarantine',
        detectedUrls: [],
        suspiciousAttachments: [],
      },
    },
  ];
  const contacts = [
    {
      resourceName: 'people/c1',
      displayName: 'Ahmet Kaya',
      emails: ['ahmet@sirket.com.tr'],
    },
  ];

  const alerts = checkSendersAgainstContacts(messages, contacts);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].matchedContactName, 'Ahmet Kaya');
});

test('computes deterministic anti-cheat integrity score and checksum', () => {
  const config: SecurityConfig = {
    ownerId: 'u1',
    isLocked: true,
    autoScanAttachments: true,
    phishingShield: true,
    linkInspector: true,
    blockDangerousExtensions: true,
    autoQuarantineLabel: true,
    doubleConfirmDelete: true,
    gmailPermissionGranted: true,
    autoVaultEnabled: true,
    strictIdentityCheck: true,
    lockedAt: '2026-12-25T10:00:00Z',
  };

  const full = computeShieldIntegrity({
    emailVerified: true,
    config,
    permissions: {
      hasGmailModify: true,
      hasGmailReadonly: true,
      hasDriveReadonly: true,
      hasCalendarReadonly: true,
      hasContactsReadonly: true,
      grantedScopes: [],
    },
    firestoreConnected: true,
  });

  assert.equal(full.score, 100);
  assert.equal(full.tier, 'TAM KİLİTLİ');
  assert.equal(full.checksum.length, 8);
  assert.equal(full.connectedAppsCount, 4);
});

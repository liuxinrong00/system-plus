import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signAuditDocument } from '../../src/security/audit-signing.mjs';
import {
  BACKUP_MANIFEST_SIGNING_PURPOSES,
  createBackupManifest,
  createExportManifest,
  signBackupManifest,
  signExportManifest,
  verifyBackupManifest,
  verifyExportManifest,
} from '../../src/shared/backup-manifest.mjs';

function isBoundedManifestError(error) {
  assert.equal(error?.name, 'SafeError');
  assert.equal(error?.code, 'BACKUP_MANIFEST_INVALID');
  assert.equal(error?.status, 422);
  assert.equal(error?.message, 'Backup/export manifest is invalid.');
  return true;
}

async function signingConfig(t) {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-backup-manifest-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const pair = generateKeyPairSync('ed25519');
  const privatePath = join(root, 'private.pem');
  const publicPath = join(root, 'public.pem');
  await Promise.all([
    writeFile(privatePath, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 }),
    writeFile(publicPath, pair.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 }),
  ]);
  return { auditPrivateKeyPath: privatePath, auditPublicKeyPath: publicPath, secretDirectory: root };
}

function hashAt(sequence, value) {
  return sequence === 0 ? 'GENESIS' : value.repeat(64);
}

async function manifestInput(config, {
  kind = 'backup',
  bookmark = null,
  tipSequence = 0,
  checkpointSequence = 0,
} = {}) {
  const tipHash = hashAt(tipSequence, 'a');
  const checkpointHash = checkpointSequence === tipSequence
    ? tipHash
    : hashAt(checkpointSequence, 'b');
  const checkpoint = Object.freeze({
    version: 1,
    sequence: checkpointSequence,
    hash: checkpointHash,
  });
  const checkpointSignature = await signAuditDocument(config, 'checkpoint', checkpoint);
  const isExport = kind === 'export';
  return {
    database: {
      engine: isExport ? 'd1' : 'sqlite',
      identityHash: 'c'.repeat(64),
      bookmark: isExport ? bookmark : null,
    },
    migrations: {
      minimum: 1,
      maximum: 4,
      current: 4,
      ledger: [1, 2, 3, 4].map((version) => ({
        version,
        checksum: String(version).repeat(64),
      })),
    },
    releaseSha: 'd'.repeat(40),
    writerEpoch: 7,
    audit: {
      tip: { sequence: tipSequence, hash: tipHash },
      checkpoint: {
        sequence: checkpointSequence,
        hash: checkpointHash,
        signature: checkpointSignature,
      },
    },
    artifact: {
      format: isExport ? 'd1-sql' : 'sqlite',
      sha256: 'e'.repeat(64),
      bytes: 4_096,
    },
    counts: {
      business: {
        users: 2,
        instances: 1,
        pools: 1,
        members: 1,
        operations: 1,
        alerts: 0,
      },
      pending: {
        operations: {
          planned: 0,
          awaitingApproval: 0,
          approved: 0,
          awaitingSecret: 0,
          ready: 0,
          dispatching: 0,
          verifying: 0,
          outcomeUnknown: 1,
          reconciling: 0,
          manualIntervention: 0,
        },
        jobs: { ready: 0, leased: 0, retryWait: 0 },
      },
    },
    storage: {
      migrations: 4,
      users: 2,
      sessions: 0,
      instances: 1,
      pools: 1,
      members: 1,
      operations: 1,
      approvals: 0,
      jobs: 0,
      healthChecks: 0,
      alerts: 0,
      auditEvents: tipSequence,
      auditCheckpoints: 1,
      operationObservations: 0,
      reauthTickets: 0,
      loginLimiterBuckets: 0,
      loginLimiterReservations: 0,
      operationalControl: 1,
    },
    targetFingerprint: 'f'.repeat(64),
    retentionClass: 'operational',
    actorId: '11111111-1111-4111-8111-111111111111',
    capturedAt: '2026-07-28T00:00:00.000Z',
  };
}

test('backup manifests bind storage audit counts to zero, base, and nonzero chain tips', async (t) => {
  const config = await signingConfig(t);
  const chains = [
    { name: 'zero', tipSequence: 0, checkpointSequence: 0 },
    { name: 'base', tipSequence: 1, checkpointSequence: 1 },
    { name: 'nonzero', tipSequence: 37, checkpointSequence: 11 },
  ];

  for (const chain of chains) {
    const document = createBackupManifest(await manifestInput(config, chain));
    assert.equal(document.storage.auditEvents, document.audit.tip.sequence, chain.name);
    const envelope = await signBackupManifest(config, document);
    assert.deepEqual(await verifyBackupManifest(config, envelope), document, chain.name);
  }
});

test('signing and verification reject an audit-count mismatch with a bounded manifest error', async (t) => {
  const config = await signingConfig(t);
  const document = createBackupManifest(await manifestInput(config, {
    tipSequence: 37,
    checkpointSequence: 11,
  }));
  const mismatched = structuredClone(document);
  mismatched.storage.auditEvents = 36;

  await assert.rejects(signBackupManifest({
    ...config,
    auditPrivateKeyPath: join(config.secretDirectory, 'must-not-be-read.pem'),
  }, mismatched), isBoundedManifestError);

  const signature = await signAuditDocument(
    config,
    BACKUP_MANIFEST_SIGNING_PURPOSES.BACKUP,
    mismatched,
  );
  await assert.rejects(
    verifyBackupManifest(config, { document: mismatched, signature }),
    isBoundedManifestError,
  );
});

test('D1 bookmark forms survive signed JSON round-trips byte for byte', async (t) => {
  const config = await signingConfig(t);
  const bookmarks = [
    '01234567-89abcdef-fedcba98-0123456789abcdef0123456789abcdef',
    'D1:v2/WEUR?cursor=AQIDBA==-_~&Shard=Blue-7',
    '  Opaque/東京/Δ/🚀?Case=Preserved  ',
    '界'.repeat(1_365),
    'z'.repeat(4_096),
  ];

  for (const bookmark of bookmarks) {
    const document = createExportManifest(await manifestInput(config, {
      kind: 'export',
      bookmark,
      tipSequence: 1,
      checkpointSequence: 1,
    }));
    assert.equal(document.database.bookmark, bookmark);
    const envelope = await signExportManifest(config, document);
    const persistedEnvelope = JSON.parse(JSON.stringify(envelope));
    const verified = await verifyExportManifest(config, persistedEnvelope);
    assert.equal(verified.database.bookmark, bookmark);
    assert.ok(Buffer.from(verified.database.bookmark, 'utf8').equals(Buffer.from(bookmark, 'utf8')));
  }
});

test('D1 bookmarks reject empty, overlength, and control-character values', async (t) => {
  const config = await signingConfig(t);
  const baseInput = await manifestInput(config, {
    kind: 'export',
    bookmark: 'valid-opaque-bookmark',
    tipSequence: 1,
    checkpointSequence: 1,
  });
  const validDocument = createExportManifest(baseInput);
  const invalidBookmarks = [
    { name: 'empty', value: '' },
    { name: 'overlength ASCII', value: 'x'.repeat(4_097) },
    { name: 'overlength UTF-8', value: '界'.repeat(1_366) },
    { name: 'NUL control', value: 'opaque\u0000bookmark' },
    { name: 'line-feed control', value: 'opaque\nbookmark' },
    { name: 'DEL control', value: 'opaque\u007fbookmark' },
    { name: 'C1 control', value: 'opaque\u0085bookmark' },
  ];

  for (const { name, value } of invalidBookmarks) {
    const input = structuredClone(baseInput);
    input.database.bookmark = value;
    assert.throws(() => createExportManifest(input), isBoundedManifestError, name);

    const rawDocument = structuredClone(validDocument);
    rawDocument.database.bookmark = value;
    const signature = await signAuditDocument(
      config,
      BACKUP_MANIFEST_SIGNING_PURPOSES.EXPORT,
      rawDocument,
    );
    await assert.rejects(
      verifyExportManifest(config, { document: rawDocument, signature }),
      isBoundedManifestError,
      name,
    );
  }
});

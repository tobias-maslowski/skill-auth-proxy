import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { applyExtraCaCertificates, loadExtraCaCertificates } from '../src/proxy/config.mjs';

function makeCertPem(dir, name, { isCa }) {
  const keyPath = path.join(dir, `${name}.key`);
  const certPath = path.join(dir, `${name}.pem`);
  execFileSync(
    '/usr/bin/openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      `/CN=sap-test-${name}`,
      '-addext',
      isCa ? 'basicConstraints=critical,CA:TRUE' : 'basicConstraints=critical,CA:FALSE',
      '-keyout',
      keyPath,
      '-out',
      certPath,
    ],
    { stdio: 'ignore' },
  );
  fs.chmodSync(certPath, 0o600);
  return { certPath, pem: fs.readFileSync(certPath, 'utf8') };
}

test('loadExtraCaCertificates: loads valid single and multi-CA PEM bundles and rejects non-CA, corrupt, empty, or lax files', () => {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'sap-ca-'));
  fs.chmodSync(dir, 0o700);
  try {
    const ca1 = makeCertPem(dir, 'ca1', { isCa: true });
    const ca2 = makeCertPem(dir, 'ca2', { isCa: true });
    const leaf = makeCertPem(dir, 'leaf', { isCa: false });

    // Single valid CA
    const pemsSingle = loadExtraCaCertificates([ca1.certPath]);
    assert.equal(pemsSingle.length, 1);
    assert.match(pemsSingle[0], /^-----BEGIN CERTIFICATE-----/);

    // Multi-CA bundle in one file
    const bundlePath = path.join(dir, 'bundle.pem');
    fs.writeFileSync(bundlePath, `${ca1.pem}\n${ca2.pem}`, { mode: 0o600 });
    assert.equal(loadExtraCaCertificates([bundlePath]).length, 2);

    // Non-CA leaf cert is rejected
    assert.throws(
      () => loadExtraCaCertificates([leaf.certPath]),
      /non-CA certificate/,
    );

    // Empty / non-PEM file is rejected
    const emptyPath = path.join(dir, 'empty.pem');
    fs.writeFileSync(emptyPath, 'not a certificate\n', { mode: 0o600 });
    assert.throws(
      () => loadExtraCaCertificates([emptyPath]),
      /no PEM certificate found/,
    );

    // Corrupt PEM block is rejected
    const corruptPath = path.join(dir, 'corrupt.pem');
    fs.writeFileSync(corruptPath, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', { mode: 0o600 });
    assert.throws(
      () => loadExtraCaCertificates([corruptPath]),
      /invalid certificate/,
    );

    // Lax permissions (0644) are rejected when verifyPermissions is true
    const laxPath = path.join(dir, 'lax.pem');
    fs.writeFileSync(laxPath, ca1.pem, { mode: 0o644 });
    fs.chmodSync(laxPath, 0o644);
    assert.throws(
      () => loadExtraCaCertificates([laxPath], { verifyPermissions: true }),
      /0600|mode|permission/i,
    );
    // Succeeds when verifyPermissions is false
    assert.equal(loadExtraCaCertificates([laxPath], { verifyPermissions: false }).length, 1);

    // applyExtraCaCertificates([]) is a safe no-op
    assert.doesNotThrow(() => applyExtraCaCertificates([]));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

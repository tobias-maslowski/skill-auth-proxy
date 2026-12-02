import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const MAX_SEED_CHARS = 256;

export class TotpSeedError extends Error {}

function decodeBase32(text) {
  const clean = text.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  if (!clean || clean.length > MAX_SEED_CHARS) throw new TotpSeedError('TOTP seed has invalid length');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new TotpSeedError('TOTP seed is not valid base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length < 10) throw new TotpSeedError('TOTP seed is shorter than 80 bits');
  return Buffer.from(out);
}

// Accepts a bare base32 seed or an otpauth://totp/... URI carrying `secret=`.
export function parseTotpSeed(raw) {
  const text = String(raw).trim();
  if (/^otpauth:\/\//i.test(text)) {
    let url;
    try {
      url = new URL(text);
    } catch {
      throw new TotpSeedError('TOTP otpauth URI is malformed');
    }
    if (url.hostname.toLowerCase() !== 'totp') throw new TotpSeedError('otpauth URI type must be totp');
    const q = url.searchParams;
    const algorithm = q.get('algorithm');
    if (algorithm && algorithm.toUpperCase() !== 'SHA1') throw new TotpSeedError('only SHA1 TOTP is supported');
    if (q.has('digits') && q.get('digits') !== '6') throw new TotpSeedError('only 6-digit TOTP is supported');
    if (q.has('period') && q.get('period') !== '30') throw new TotpSeedError('only a 30s TOTP period is supported');
    const secret = q.get('secret');
    if (!secret) throw new TotpSeedError('TOTP otpauth URI has no secret');
    return decodeBase32(secret);
  }
  return decodeBase32(text);
}

// RFC 6238 with the universal authenticator defaults: HMAC-SHA1, 6 digits, 30s step.
export function totpCode(seed, nowMs = Date.now()) {
  const key = Buffer.isBuffer(seed) ? seed : parseTotpSeed(seed);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 30000)));
  const h = crypto.createHmac('sha1', key).update(counter).digest();
  const o = h[h.length - 1] & 0x0f;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, '0');
}

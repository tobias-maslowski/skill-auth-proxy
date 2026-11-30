export const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
export const FORBIDDEN_HEADERS = new Set([
  'host', 'authorization', 'cookie', 'transfer-encoding', 'content-length',
  'content-encoding', 'connection', 'upgrade', 'expect', 'x-http-method-override',
  'x-http-method', 'x-method-override', 'x-original-url', 'x-rewrite-url', 'forwarded',
]);
export const BASELINE_SAFE_HEADERS = new Set(['accept', 'accept-language', 'content-type', 'if-none-match', 'if-match']);
export const BLOCKED_QUERY_KEYS = new Set([
  '_method', 'access_token', 'api_key', 'apikey', 'token', 'key', 'private_token', 'client_secret', 'auth',
]);


const PRINTABLE_NON_SPACE_ASCII_RE = /^[\x21-\x7E]+$/;
export const asciiLower = (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
export const BINDING_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const PCHAR_NO_SEMI = new Set(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,=:@".split('').map((c) => c.charCodeAt(0)),
);

export const isForbiddenHeader = (name) => {
  const lower = name.toLowerCase();
  return (
    FORBIDDEN_HEADERS.has(lower) ||
    lower.startsWith('proxy-') ||
    lower.startsWith('x-forwarded-') ||
    lower.startsWith('x-sap-')
  );
};

export function encodePcharSegment(segment) {
  let out = '';
  for (const b of Buffer.from(segment, 'utf8')) {
    out += PCHAR_NO_SEMI.has(b) ? String.fromCharCode(b) : '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

export function assertCanonicalHttpsOrigin(raw, label = 'origin') {
  if (typeof raw !== 'string' || !raw) throw new Error(`${label} must be a non-empty string`);
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${label} is not a valid URL: ${raw}`); }
  if (u.protocol !== 'https:') throw new Error(`${label} must use https: scheme: ${raw}`);
  if (u.username || u.password || u.pathname !== '/' || u.search || u.hash || !u.hostname || u.hostname.endsWith('.')) {
    throw new Error(`${label} must be a bare canonical origin: ${raw}`);
  }
  if (raw !== u.origin) throw new Error(`${label} must already be in canonical form (${u.origin}): ${raw}`);
  return u.origin;
}

export function assertCanonicalHttpsEndpointUrl(raw, label = 'endpointUrl') {
  if (typeof raw !== 'string' || !raw || !PRINTABLE_NON_SPACE_ASCII_RE.test(raw)) {
    throw new Error(`${label} must be a non-empty printable ASCII URL`);
  }
  if (raw.includes('#') || raw.includes('\\')) {
    throw new Error(`${label} must not contain fragments or backslashes: ${raw}`);
  }
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${label} is not a valid URL: ${raw}`); }
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || !u.hostname || u.hostname.endsWith('.')) {
    throw new Error(`${label} must be a canonical https: URL without userinfo or trailing dot: ${raw}`);
  }
  const afterOrigin = raw.slice(u.origin.length);
  if (!raw.startsWith(u.origin) || (afterOrigin !== '' && !afterOrigin.startsWith('/') && !afterOrigin.startsWith('?'))) {
    throw new Error(`${label} must use canonical lowercase host without default :443 port (${u.origin}): ${raw}`);
  }
  const qIdx = afterOrigin.indexOf('?');
  const rawPath = qIdx === -1 ? afterOrigin : afterOrigin.slice(0, qIdx);
  if (rawPath.includes('//') || rawPath.split('/').some((seg) => seg === '.' || seg === '..') ||
      u.pathname.includes('//') || u.pathname.split('/').some((seg) => seg === '..')) {
    throw new Error(`${label} must not contain ".", "..", or "//" path segments: ${raw}`);
  }
  return raw;
}

export function assertCanonicalIssuerUrl(raw, label = 'issuer') {
  if (typeof raw !== 'string' || !raw || !PRINTABLE_NON_SPACE_ASCII_RE.test(raw)) {
    throw new Error(`${label} must be a non-empty printable ASCII URL`);
  }
  if (raw.includes('?') || raw.includes('#') || raw.includes('\\')) {
    throw new Error(`${label} must not contain query, fragment, or backslash: ${raw}`);
  }
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${label} is not a valid URL: ${raw}`); }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || !u.hostname || u.hostname.endsWith('.')) {
    throw new Error(`${label} must be a canonical https: issuer URL: ${raw}`);
  }
  const rawPath = raw.slice(u.origin.length);
  if (!raw.startsWith(u.origin) || (rawPath !== '' && !rawPath.startsWith('/'))) {
    throw new Error(`${label} must use canonical lowercase origin without default :443 port (${u.origin}): ${raw}`);
  }
  if (rawPath.includes('//') || rawPath.split('/').some((seg) => seg === '.' || seg === '..') ||
      u.pathname.includes('//') || u.pathname.split('/').some((seg) => seg === '..')) {
    throw new Error(`${label} must not contain ".", "..", or "//" path segments: ${raw}`);
  }
  return raw;
}

export const splitPattern = (p) => {
  const trimmed = p.replace(/^\/|\/$/g, '');
  return trimmed === '' ? [] : trimmed.split('/');
};

import { isUtf8 } from 'node:buffer';
import crypto from 'node:crypto';

// ADR-0012 §3: one immutable review snapshot per confirmed request, rendered best-effort for the
// dialog preview and the "View Request…" full view. Agent-authored content is never trusted:
// every content line is sanitised and prefixed with CONTENT_PREFIX so it cannot pose as UI text.
//
// Rendering is lazy end to end: renderers are generators that yield one item (logical line) at a time,
// and each item is sanitised and wrapped in fixed-size segments. Consumers stop pulling when their
// budget is spent, so no intermediate grows beyond a small multiple of the input or the output budget.

export const PREVIEW_MAX_LINES = 12;
export const PREVIEW_MAX_BYTES = 800;
export const REVIEW_LINE_MAX_CHARS = 100;
export const FULL_VIEW_MAX_BYTES = 1024 * 1024;
export const MAX_FULL_VIEW_LABELS = 200;
export const JSON_INDENT_CAP = 32;
export const CONTENT_PREFIX = '│ ';
export const NOT_REVIEWABLE = '⚠ NOT REVIEWABLE';
export const UNTRUSTED_BEGIN = '--- Request content (untrusted) ---';
export const UNTRUSTED_END = '--- End of untrusted content ---';

export const STRIP_DISPLAY_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\u115F\u1160\u2800\u3164\uFFA0\p{Cf}\p{Cs}]/gu;
export const COMBINING_FLOOD_RE = /\p{Mn}{3,}/gu;
export const UNICODE_SPACE_RE = /\p{Zs}+/gu;

const ESCAPE_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\u115F\u1160\u2800\u3164\uFFA0\p{Cf}\p{Cs}]/gu;
const VISIBLE_ESCAPE_RE = /[\x00-\x1F\x7F-\x9F\u2028\u2029\u115F\u1160\u2800\u3164\uFFA0\p{Cf}\p{Cs}]|(?! )\p{Zs}/gu;
const PRINTABLE_ASCII_RE = /^[\x20-\x7E]*$/;
const PARAM_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const QUOTED_RE = /"((?:[^"\\]|\\[\s\S])*)"/y;
const UTF8_CHARSETS = new Set(['utf-8', 'utf8', 'us-ascii']);
const JSON_NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const MAX_JSON_DEPTH = 512;
const MAX_MULTIPART_PARTS = 10_000;
const MAX_LEADING_SPACES = 64;
// Raw code units sanitised per step; the escaped segment is at most ~9x this.
const SEGMENT_CHARS = 512;
const REDACTED = '[REDACTED]';
const REDACTED_BUF = Buffer.from(REDACTED, 'utf8');

export function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/** Build the immutable snapshot from exactly the values the daemon will forward. Credentials are never part of it. */
export function buildReviewSnapshot({ method, url, headers = {}, body = Buffer.alloc(0) }) {
  const headerList = Object.entries(headers)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => Object.freeze([k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v)]))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(body ?? '');
  const ct = headerList.find(([k]) => k === 'content-type');
  return Object.freeze({
    method: String(method),
    url: String(url),
    headers: Object.freeze(headerList),
    body: bodyBuf,
    bodyBytes: bodyBuf.length,
    bodySha256: sha256Hex(bodyBuf),
    contentType: ct ? ct[1] : null,
  });
}

/**
 * Parse a `Content-Type`/`Content-Disposition` value. Quoted strings are respected; empty segments are
 * skipped; segments without `=`, with a non-token name, or with junk after a quoted value set `malformed`
 * and are skipped without stopping later parameters. `params` holds the first value per name, `all` every
 * value, and `duplicates` the names that occur more than once (servers disagree on which one wins).
 */
export function parseContentType(raw) {
  const params = new Map();
  const all = new Map();
  let malformed = false;
  if (typeof raw !== 'string' || !raw.trim()) return { essence: null, params, all, malformed, duplicates: [] };
  const n = raw.length;
  const semi = raw.indexOf(';');
  const essence = (semi === -1 ? raw : raw.slice(0, semi)).trim().toLowerCase() || null;
  let i = semi === -1 ? n : semi + 1;
  const isWs = (c) => c === ' ' || c === '\t';
  while (i < n) {
    let k = i;
    while (k < n && raw[k] !== '=' && raw[k] !== ';') k++;
    const name = raw.slice(i, k).trim();
    if (k >= n || raw[k] === ';') {
      if (name) malformed = true;
      i = k + 1;
      continue;
    }
    let v = k + 1;
    while (v < n && isWs(raw[v])) v++;
    let value;
    let end;
    if (raw[v] === '"') {
      QUOTED_RE.lastIndex = v;
      const m = QUOTED_RE.exec(raw);
      if (!m) {
        malformed = true;
        break;
      }
      value = m[1].replace(/\\([\s\S])/g, '$1');
      end = v + m[0].length;
      while (end < n && isWs(raw[end])) end++;
      if (end < n && raw[end] !== ';') {
        malformed = true;
        const next = raw.indexOf(';', end);
        end = next === -1 ? n : next;
      }
    } else {
      const next = raw.indexOf(';', v);
      end = next === -1 ? n : next;
      value = raw.slice(v, end).trim();
      if (value.includes('"')) malformed = true;
    }
    if (!PARAM_TOKEN_RE.test(name)) {
      malformed = true;
    } else {
      const key = name.toLowerCase();
      if (all.has(key)) all.get(key).push(value);
      else {
        all.set(key, [value]);
        params.set(key, value);
      }
    }
    i = end + 1;
  }
  const duplicates = [];
  for (const [k, vs] of all) if (vs.length > 1) duplicates.push(k);
  return { essence, params, all, malformed, duplicates };
}

/** Escape a decoded value so CR/LF, quotes, and invisible characters stay visible on one line. */
export function escapeReviewValue(s) {
  return String(s)
    .replace(/[\\"]/g, '\\$&')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t')
    .replace(ESCAPE_RE, hexEscape);
}

export function formDecode(s) {
  return s.replace(/\+/g, ' ').replace(/(?:%[0-9A-Fa-f]{2})+/g, (m) => {
    try {
      return decodeURIComponent(m);
    } catch {
      return Buffer.from(m.replace(/%/g, ''), 'hex').toString('utf8');
    }
  });
}

function scrubBody(buf, patternBuffers) {
  let out = buf;
  for (const pat of patternBuffers) {
    if (!pat.length || out.length < pat.length) continue;
    let idx = out.indexOf(pat);
    if (idx === -1) continue;
    const parts = [];
    let pos = 0;
    while (idx !== -1) {
      if (idx > pos) parts.push(out.subarray(pos, idx));
      parts.push(REDACTED_BUF);
      pos = idx + pat.length;
      idx = out.indexOf(pat, pos);
    }
    if (pos < out.length) parts.push(out.subarray(pos));
    out = Buffer.concat(parts);
  }
  return out;
}

/** Best-effort replacement of active secrets (any encoding from `buildRedactionPatterns`) in display text. */
export function redactText(s, redact) {
  let out = String(s ?? '');
  for (const pat of redact?.strings ?? []) if (pat && out.includes(pat)) out = out.replaceAll(pat, REDACTED);
  return out;
}

// Items are logical lines. `parts` are literal strings or `{ esc }` values passed through escapeReviewValue.
const item = (kind, parts) => ({ kind, parts });
const meta = (text) => item('meta', [text]);
const warn = (text) => item('warn', [text]);
const label = (text) => item('label', [text]);
const content = (...parts) => item('content', parts);
const E = (value) => ({ esc: value });

function binaryLabel(buf, sha = null) {
  return label(`${NOT_REVIEWABLE}: binary, ${buf.length} bytes, sha256 ${(sha ?? sha256Hex(buf)).slice(0, 16)}`);
}

// UTF-8 text without C0 controls other than TAB/LF/CR, and without DEL. Bytes < 0x80 are only ever ASCII in UTF-8.
function isPrintableUtf8(buf) {
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if ((b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b === 0x7f) return false;
  }
  return isUtf8(buf);
}

function* renderPairs(text, ctx) {
  let pos = 0;
  while (pos <= text.length) {
    if (ctx.labelsOnly) return;
    let amp = text.indexOf('&', pos);
    if (amp === -1) amp = text.length;
    const pair = text.slice(pos, amp);
    pos = amp + 1;
    if (pair === '') continue;
    const eq = pair.indexOf('=');
    const name = formDecode(eq === -1 ? pair : pair.slice(0, eq));
    if (eq === -1) yield content(E(name), ' (no value)');
    else yield content(E(name), ' = "', E(formDecode(pair.slice(eq + 1))), '"');
  }
}

function* renderRawText(text, ctx) {
  const re = /\r\n|\r|\n/g;
  let pos = 0;
  while (!ctx.labelsOnly) {
    re.lastIndex = pos;
    const m = re.exec(text);
    if (!m) {
      yield content(text.slice(pos));
      return;
    }
    yield content(text.slice(pos, m.index));
    pos = m.index + m[0].length;
  }
}

const INVALID_JSON = Symbol('invalid-json');
const isJsonWs = (c) => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;

function scanJsonString(text, i) {
  const n = text.length;
  let j = i + 1;
  while (j < n) {
    const c = text.charCodeAt(j);
    if (c === 0x22) return j + 1;
    if (c < 0x20) return -1;
    if (c === 0x5c) {
      const e = text[j + 1];
      if (e === 'u') {
        if (!/^[0-9a-fA-F]{4}$/.test(text.slice(j + 2, j + 6))) return -1;
        j += 6;
        continue;
      }
      if (e === undefined || !'"\\/bfnrt'.includes(e)) return -1;
      j += 2;
      continue;
    }
    j++;
  }
  return -1;
}

/** Lexical JSON event stream (no JSON.parse of the document). Throws INVALID_JSON on the first syntax error. */
function* jsonEvents(text) {
  const n = text.length;
  const stack = [];
  let expect = 'value';
  let i = 0;
  const afterValue = () => {
    expect = stack.length === 0 ? 'done' : 'commaOrEnd';
  };
  for (;;) {
    while (i < n && isJsonWs(text.charCodeAt(i))) i++;
    if (i >= n) break;
    const c = text.charCodeAt(i);
    if (expect === 'done') throw INVALID_JSON;
    if (expect === 'value') {
      if (c === 0x7b || c === 0x5b) {
        const close = c === 0x7b ? '}' : ']';
        let j = i + 1;
        while (j < n && isJsonWs(text.charCodeAt(j))) j++;
        if (text[j] === close) {
          yield ['scalar', c === 0x7b ? '{}' : '[]'];
          i = j + 1;
          afterValue();
          continue;
        }
        if (stack.length >= MAX_JSON_DEPTH) throw INVALID_JSON;
        stack.push(close);
        yield ['open', text[i]];
        i++;
        expect = close === '}' ? 'key' : 'value';
        continue;
      }
      if (c === 0x22) {
        const e = scanJsonString(text, i);
        if (e === -1) throw INVALID_JSON;
        yield ['scalar', text.slice(i, e)];
        i = e;
        afterValue();
        continue;
      }
      JSON_NUMBER_RE.lastIndex = i;
      const num = JSON_NUMBER_RE.exec(text);
      if (num && num[0].length > 0) {
        yield ['scalar', num[0]];
        i += num[0].length;
        afterValue();
        continue;
      }
      const lit = ['true', 'false', 'null'].find((w) => text.startsWith(w, i));
      if (!lit) throw INVALID_JSON;
      yield ['scalar', lit];
      i += lit.length;
      afterValue();
      continue;
    }
    if (expect === 'key') {
      if (c !== 0x22) throw INVALID_JSON;
      const e = scanJsonString(text, i);
      if (e === -1) throw INVALID_JSON;
      yield ['key', text.slice(i, e)];
      i = e;
      expect = 'colon';
      continue;
    }
    if (expect === 'colon') {
      if (c !== 0x3a) throw INVALID_JSON;
      i++;
      expect = 'value';
      continue;
    }
    // commaOrEnd
    if (c === 0x2c) {
      yield ['comma'];
      i++;
      expect = stack[stack.length - 1] === '}' ? 'key' : 'value';
      continue;
    }
    if (text[i] !== stack[stack.length - 1]) throw INVALID_JSON;
    stack.pop();
    yield ['close', text[i]];
    i++;
    afterValue();
  }
  if (expect !== 'done') throw INVALID_JSON;
}

function isValidJson(text) {
  try {
    for (const _ of jsonEvents(text));
    return true;
  } catch (err) {
    if (err === INVALID_JSON) return false;
    throw err;
  }
}

// Visual indentation is capped so deep nesting cannot multiply the rendered size; deeper levels are labelled.
function jsonIndent(depth) {
  if (depth <= JSON_INDENT_CAP) return '  '.repeat(depth);
  return `${'  '.repeat(JSON_INDENT_CAP)}[depth ${depth}] `;
}

/** Pretty-print already-validated JSON lazily: keys, order, and number literals stay verbatim. */
function* prettyJson(text, ctx) {
  let line = '';
  let depth = 0;
  let dup = false;
  const keySets = [];
  const take = () => {
    const l = dup ? `${line} ⚠ duplicate key` : line;
    dup = false;
    return l;
  };
  for (const [type, tok] of jsonEvents(text)) {
    if (ctx.labelsOnly) return;
    if (type === 'scalar') {
      line += tok;
    } else if (type === 'key') {
      let decoded = tok;
      try { decoded = JSON.parse(tok); } catch {}
      const keys = keySets[keySets.length - 1];
      if (keys.has(decoded)) dup = true;
      else keys.add(decoded);
      line += `${tok}: `;
    } else if (type === 'open') {
      keySets.push(tok === '{' ? new Set() : null);
      line += tok;
      depth++;
      yield take();
      line = jsonIndent(depth);
    } else if (type === 'comma') {
      line += ',';
      yield take();
      line = jsonIndent(depth);
    } else {
      keySets.pop();
      depth--;
      yield take();
      line = jsonIndent(depth) + tok;
    }
  }
  yield take();
}

/** Lexical JSON pretty-printer (array form). Returns null when the text is not valid JSON. */
export function prettyJsonLines(text) {
  if (!isValidJson(text)) return null;
  return [...prettyJson(text, { labelsOnly: false })];
}

const HEADER_LINE_CTL_RE = /[\u0000-\u0008\u000A-\u001F\u007F-\u009F]/;

function* headerLines(text) {
  let pos = 0;
  while (pos < text.length) {
    let e = text.indexOf('\r\n', pos);
    if (e === -1) e = text.length;
    const raw = text.slice(pos, e);
    pos = e + 2;
    if (!raw) continue;
    // obs-fold continuations and lines that are not `token ":" value` are malformed: servers disagree on them.
    const colon = raw.indexOf(':');
    // Bare CR/LF or other control characters (HTAB aside) inside a line are parsed differently by servers too.
    if (
      raw[0] === ' ' ||
      raw[0] === '\t' ||
      colon < 1 ||
      !PARAM_TOKEN_RE.test(raw.slice(0, colon)) ||
      HEADER_LINE_CTL_RE.test(raw)
    ) yield [raw, null];
    else yield [raw.slice(0, colon).toLowerCase(), raw.slice(colon + 1).trim()];
  }
}

/**
 * Locate multipart structure without rendering. Only a full delimiter counts: `--boundary` at the body
 * start or after CRLF, followed by `--` (close) or optional whitespace and CRLF. Returns null when no
 * opening delimiter exists.
 */
function scanMultipart(buf, boundary) {
  const delim = Buffer.from(`--${boundary}`, 'latin1');
  const sep = Buffer.from(`\r\n--${boundary}`, 'latin1');
  // Index just after the delimiter line (transport whitespace and CRLF, or end of body for a close
  // delimiter), or -1 when `--boundary` at `d` is not a full delimiter.
  const lineEnd = (d) => {
    let p = d + delim.length;
    const close = buf[p] === 0x2d && buf[p + 1] === 0x2d;
    if (close) p += 2;
    while (buf[p] === 0x20 || buf[p] === 0x09) p++;
    if (buf[p] === 0x0d && buf[p + 1] === 0x0a) return p + 2;
    return close && p >= buf.length ? p : -1;
  };
  const validAt = (d) => lineEnd(d) !== -1;
  const findSep = (from) => {
    let idx = buf.indexOf(sep, from);
    while (idx !== -1 && !validAt(idx + 2)) idx = buf.indexOf(sep, idx + 1);
    return idx;
  };
  let first;
  let preambleEnd;
  if (buf.subarray(0, delim.length).equals(delim) && validAt(0)) {
    first = 0;
    preambleEnd = 0;
  } else {
    const idx = findSep(0);
    if (idx === -1) return null;
    first = idx + 2;
    preambleEnd = idx;
  }
  const parts = [];
  let pos = first + delim.length;
  let closed = false;
  let epilogueStart = buf.length;
  let remainderStart = -1;
  for (;;) {
    if (buf[pos] === 0x2d && buf[pos + 1] === 0x2d) {
      closed = true;
      epilogueStart = lineEnd(pos - delim.length);
      break;
    }
    if (parts.length >= MAX_MULTIPART_PARTS) {
      remainderStart = pos - delim.length;
      break;
    }
    while (buf[pos] === 0x20 || buf[pos] === 0x09) pos++;
    pos += 2;
    const next = findSep(pos);
    if (next === -1) {
      parts.push([pos, buf.length]);
      break;
    }
    parts.push([pos, next]);
    pos = next + sep.length;
  }
  const incomplete = [];
  for (let i = 0; i < parts.length; i++) {
    const [start, end] = parts[i];
    if (!partSplit(buf.subarray(start, end))) incomplete.push(i + 1);
  }
  return { preambleEnd, parts, closed, epilogueStart, remainderStart, incomplete };
}

function ambiguityNote(parsed) {
  const notes = [];
  if (parsed.malformed) notes.push('malformed');
  if (parsed.duplicates.length) notes.push(`duplicate ${parsed.duplicates.slice(0, 4).map((d) => escapeReviewValue(d).slice(0, 32)).join(', ')}`);
  return notes.join('; ');
}

// Split a part into header text and body; null when there is no header/body separator (incomplete part).
function partSplit(part) {
  if (part[0] === 0x0d && part[1] === 0x0a) return { headerText: '', partBody: part.subarray(2) };
  const he = part.indexOf('\r\n\r\n');
  if (he === -1) return null;
  return { headerText: part.subarray(0, he).toString('utf8'), partBody: part.subarray(he + 4) };
}

function* renderPart(part, partNo, ctx) {
  const split = partSplit(part);
  const headerText = split ? split.headerText : part.toString('latin1');
  const partBody = split ? split.partBody : Buffer.alloc(0);
  let disp = null;
  let ctHeader = null;
  let dupHeaders = false;
  let badLines = 0;
  for (const [k, v] of headerLines(headerText)) {
    if (v === null) badLines++;
    else if (k === 'content-disposition') {
      if (disp !== null) dupHeaders = true;
      else disp = v ?? '';
    } else if (k === 'content-type') {
      if (ctHeader !== null) dupHeaders = true;
      else ctHeader = v ?? '';
    }
  }
  yield meta(`Part ${partNo} (${partBody.length} bytes):`);
  if (!split) yield label(`${NOT_REVIEWABLE}: part ${partNo} has no header/body separator, ${part.length} bytes shown as headers`);
  if (split && badLines > 0) yield label(`${NOT_REVIEWABLE}: part ${partNo} has ${badLines} folded or malformed header line(s); servers may join or drop them`);
  if (dupHeaders) yield label(`${NOT_REVIEWABLE}: part ${partNo} has duplicate Content-Disposition or Content-Type headers`);
  const dispParsed = parseContentType(disp ?? '');
  const note = disp ? ambiguityNote(dispParsed) : '';
  if (note) yield label(`${NOT_REVIEWABLE}: part ${partNo} Content-Disposition parameters are ambiguous (${note})`);
  if (!ctx.labelsOnly) {
    const names = dispParsed.all.get('name') ?? [];
    if (names.length === 0) yield content('name = (none)');
    for (const v of names) yield content('name = "', E(v), '"');
    for (const v of dispParsed.all.get('filename') ?? []) yield content('filename = "', E(v), '"');
    yield ctHeader ? content('content-type = "', E(ctHeader), '"') : content('content-type = (none)');
    for (const [k, v] of headerLines(headerText)) {
      if (ctx.labelsOnly) break;
      if (v === null) yield content('header line (malformed) "', E(k), '"');
      else if (k === 'content-disposition' || k === 'content-type') continue;
      else yield content('header ', E(k), ' = "', E(v), '"');
    }
  }
  yield* renderBody(partBody, ctHeader || 'text/plain', 1, null, ctx);
}

function* renderMultipart(buf, plan, ctx) {
  if (plan.remainderStart !== -1) {
    const rest = buf.subarray(plan.remainderStart);
    yield label(`${NOT_REVIEWABLE}: multipart content after part ${MAX_MULTIPART_PARTS} not parsed, ${rest.length} bytes, sha256 ${sha256Hex(rest).slice(0, 16)}`);
  }
  if (!plan.closed && plan.remainderStart === -1) {
    yield label(`${NOT_REVIEWABLE}: multipart body has no closing boundary; servers may parse the last part differently`);
  }
  if (plan.incomplete.length > 0) {
    const shown = plan.incomplete.slice(0, 8).join(', ');
    const more = plan.incomplete.length > 8 ? ` (+${plan.incomplete.length - 8} more)` : '';
    yield label(`${NOT_REVIEWABLE}: ${plan.incomplete.length} incomplete multipart part(s) without header/body separator: ${shown}${more}`);
  }
  const preamble = buf.subarray(0, plan.preambleEnd);
  if (preamble.toString('latin1').trim()) {
    yield meta(`Preamble (${preamble.length} bytes):`);
    yield* renderBody(preamble, 'text/plain', 1, null, ctx);
  }
  let partNo = 0;
  for (const [start, end] of plan.parts) yield* renderPart(buf.subarray(start, end), ++partNo, ctx);
  if (plan.closed) {
    const epilogue = buf.subarray(plan.epilogueStart);
    if (epilogue.toString('latin1').trim()) {
      yield meta(`Epilogue (${epilogue.length} bytes):`);
      yield* renderBody(epilogue, 'text/plain', 1, null, ctx);
    }
  }
}

/**
 * Render body bytes according to ADR-0012 §3. `depth > 0` is a multipart part. Setting `ctx.labelsOnly`
 * makes every renderer stop producing content and only report `NOT REVIEWABLE` labels.
 */
export function* renderBody(buf, contentType, depth = 0, wholeBodySha = null, ctx = { labelsOnly: false }) {
  if (buf.length === 0) return;
  const parsed = parseContentType(contentType);
  const { essence, params } = parsed;
  const note = ambiguityNote(parsed);
  if (note) yield label(`${NOT_REVIEWABLE}: ambiguous content-type parameters (${note})`);
  const badCharset = (parsed.all.get('charset') ?? []).find((c) => !UTF8_CHARSETS.has(c.toLowerCase()));
  if (badCharset !== undefined) {
    yield label(`${NOT_REVIEWABLE}: charset ${escapeReviewValue(badCharset).slice(0, 40)}`);
    yield binaryLabel(buf, wholeBodySha);
    return;
  }
  if (essence === 'multipart/form-data' && depth === 0) {
    const boundary = params.get('boundary');
    const plan = boundary && boundary.length <= 200 ? scanMultipart(buf, boundary) : null;
    if (plan) {
      yield* renderMultipart(buf, plan, ctx);
      return;
    }
    yield label(`${NOT_REVIEWABLE}: multipart body has no usable opening boundary; shown by content`);
  }
  if (!isPrintableUtf8(buf)) {
    yield binaryLabel(buf, wholeBodySha);
    return;
  }
  if (ctx.labelsOnly) return;
  const text = buf.toString('utf8');
  if (essence === 'application/json' || essence?.endsWith('+json')) {
    if (isValidJson(text)) {
      for (const l of prettyJson(text, ctx)) yield content(l);
    } else {
      yield warn('⚠ invalid JSON: shown as raw text');
      yield* renderRawText(text, ctx);
    }
    return;
  }
  if (essence === 'application/x-www-form-urlencoded') {
    yield* renderPairs(text, ctx);
    return;
  }
  if (essence?.startsWith('text/') || essence === 'application/xml' || essence?.endsWith('+xml')) {
    yield* renderRawText(text, ctx);
    return;
  }
  yield warn(`⚠ content type ${essence ? escapeReviewValue(essence).slice(0, 64) : '(none)'}: shown as text`);
  yield* renderRawText(text, ctx);
}

function* reviewItems(snapshot, redact, ctx) {
  const buffers = redact?.buffers ?? [];
  const url = redactText(snapshot.url, redact);
  const q = url.indexOf('?');
  if (q !== -1 && q < url.length - 1 && !ctx.labelsOnly) {
    yield meta('Query:');
    yield* renderPairs(url.slice(q + 1), ctx);
  }
  if (snapshot.bodyBytes > 0) {
    const essence = parseContentType(snapshot.contentType).essence;
    if (!ctx.labelsOnly) yield meta(`Body (${snapshot.bodyBytes} bytes${essence ? `, ${escapeReviewValue(essence).slice(0, 64)}` : ''}):`);
    const body = buffers.length ? scrubBody(snapshot.body, buffers) : snapshot.body;
    yield* renderBody(body, snapshot.contentType, 0, body === snapshot.body ? snapshot.bodySha256 : null, ctx);
  } else if (!ctx.labelsOnly) {
    yield meta('Body: (none)');
  }
  if (snapshot.headers.length > 0 && !ctx.labelsOnly) {
    yield meta('Headers:');
    for (const [k, v] of snapshot.headers) {
      if (ctx.labelsOnly) return;
      yield content(E(k), ' = "', E(redactText(v, redact)), '"');
    }
  }
}

function hexEscape(c) {
  return `\\u{${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}}`;
}

const isHighSurrogate = (c) => c >= 0xd800 && c <= 0xdbff;
const isLowSurrogate = (c) => c >= 0xdc00 && c <= 0xdfff;

/**
 * Sanitise `s` in fixed-size, surrogate-safe segments. Combining-mark floods are located on the whole
 * string (lazily), so a segment boundary cannot split a flood into harmless-looking pieces.
 */
function* sanitizeSegments(s, esc) {
  if (s.length <= SEGMENT_CHARS && PRINTABLE_ASCII_RE.test(s)) {
    yield esc ? s.replace(/[\\"]/g, '\\$&') : s;
    return;
  }
  const floodRe = new RegExp(COMBINING_FLOOD_RE.source, 'gu');
  let flood = null;
  const nextFlood = () => {
    const m = floodRe.exec(s);
    flood = m ? [m.index, m.index + m[0].length] : null;
  };
  nextFlood();
  let pos = 0;
  while (pos < s.length) {
    let end = Math.min(s.length, pos + SEGMENT_CHARS);
    if (end < s.length && isHighSurrogate(s.charCodeAt(end - 1)) && isLowSurrogate(s.charCodeAt(end))) end++;
    let out = '';
    let p = pos;
    while (p < end) {
      while (flood && flood[1] <= p) nextFlood();
      if (flood && flood[0] <= p) {
        const e = Math.min(end, flood[1]);
        out += Array.from(s.slice(p, e), hexEscape).join('');
        p = e;
        continue;
      }
      const e = flood ? Math.min(end, flood[0]) : end;
      const piece = s.slice(p, e);
      out += (esc ? escapeReviewValue(piece) : piece).replace(VISIBLE_ESCAPE_RE, hexEscape);
      p = e;
    }
    yield out;
    pos = end;
  }
}

/** The display form of an item as a stream of segments; nothing is silently altered except capped leading spaces. */
function* formatSegments(it) {
  const isContent = it.kind === 'content';
  if (isContent) yield CONTENT_PREFIX;
  let leading = true;
  let lead = 0;
  for (const p of it.parts) {
    const esc = typeof p !== 'string';
    let s = String(esc ? p.esc : p);
    if (leading) {
      let k = 0;
      while (k < s.length && s.charCodeAt(k) === 0x20) k++;
      lead += k;
      if (k === s.length) continue;
      s = s.slice(k);
      leading = false;
      if (isContent && lead > 0) yield ' '.repeat(Math.min(lead, MAX_LEADING_SPACES));
    }
    yield* sanitizeSegments(s, esc);
  }
  if (leading && isContent && lead > 0) yield ' '.repeat(Math.min(lead, MAX_LEADING_SPACES));
}

// Index just after the first `n` code points of `s` (or s.length).
function cpOffset(s, n) {
  if (s.length <= n) return s.length;
  let i = 0;
  for (let k = 0; k < n && i < s.length; k++) {
    i += isHighSurrogate(s.charCodeAt(i)) && i + 1 < s.length && isLowSurrogate(s.charCodeAt(i + 1)) ? 2 : 1;
  }
  return i;
}

/** First display line of an item, cut at `max` code points with a visible `…`. Consumes only what it shows. */
function cutItem(it, max = REVIEW_LINE_MAX_CHARS) {
  let buf = '';
  for (const seg of formatSegments(it)) {
    buf += seg;
    if (cpOffset(buf, max) < buf.length) return { line: buf.slice(0, cpOffset(buf, max - 1)) + '…', clipped: true };
  }
  return { line: buf, clipped: false };
}

/** All display lines of an item: the first at `max` code points, continuations prefixed `↪ `. */
function* wrapItem(it, max = REVIEW_LINE_MAX_CHARS) {
  let buf = '';
  let first = true;
  for (const seg of formatSegments(it)) {
    buf += seg;
    for (;;) {
      const cut = cpOffset(buf, first ? max : max - 2);
      if (cut >= buf.length) break;
      yield (first ? '' : '↪ ') + buf.slice(0, cut);
      buf = buf.slice(cut);
      first = false;
    }
  }
  if (first || buf.length) yield (first ? '' : '↪ ') + buf;
}

/**
 * Make a rendered line safe to display without hiding anything: controls, bidi/zero-width/filler characters,
 * non-ASCII spaces, and combining-mark floods become visible `\u{XXXX}` escapes; ASCII spaces stay verbatim.
 */
export function sanitizeReviewLine(raw) {
  let out = '';
  for (const seg of formatSegments(item('raw', [String(raw)]))) out += seg;
  const s = String(raw);
  let lead = 0;
  while (lead < s.length && s.charCodeAt(lead) === 0x20) lead++;
  return ' '.repeat(Math.min(lead, MAX_LEADING_SPACES)) + out;
}

/** Raw size of the reviewable request content (query, body, headers) in bytes. */
function contentBytes(snapshot) {
  const q = snapshot.url.indexOf('?');
  let total = snapshot.bodyBytes + (q === -1 ? 0 : Buffer.byteLength(snapshot.url.slice(q + 1), 'utf8'));
  for (const [k, v] of snapshot.headers) total += Buffer.byteLength(k, 'utf8') + Buffer.byteLength(v, 'utf8');
  return total;
}

/**
 * Dialog preview: max 12 lines / 800 bytes, each line cut at 100 characters. A cut line marks the preview
 * as truncated but does not stop later lines; once the line/byte budget is spent, rendering switches to
 * labels-only so `NOT REVIEWABLE` labels further down are still reported (in `labels`).
 */
export function renderPreview(snapshot, { redact = null, maxLines = PREVIEW_MAX_LINES, maxBytes = PREVIEW_MAX_BYTES } = {}) {
  const ctx = { labelsOnly: false };
  const lines = [];
  const hiddenLabels = [];
  let shownBytes = 0;
  let clipped = false;
  let budgetSpent = false;
  let labelCount = 0;
  let shownLabels = 0;
  for (const it of reviewItems(snapshot, redact, ctx)) {
    const isLabel = it.kind === 'label';
    if (isLabel) labelCount++;
    if (!budgetSpent) {
      const { line, clipped: cut } = cutItem(it);
      const b = Buffer.byteLength(line, 'utf8') + 1;
      if (lines.length < maxLines && shownBytes + b <= maxBytes) {
        lines.push(line);
        shownBytes += b;
        if (cut) clipped = true;
        if (isLabel) shownLabels++;
        continue;
      }
      budgetSpent = true;
      ctx.labelsOnly = true;
    }
    if (isLabel && hiddenLabels.length < 4) hiddenLabels.push(cutItem(it).line);
  }
  const extraLabels = labelCount - shownLabels - hiddenLabels.length;
  if (extraLabels > 0) hiddenLabels.push(`${NOT_REVIEWABLE}: ${extraLabels} more item(s) — use "View Request…"`);
  return {
    lines,
    truncated: clipped || budgetSpent,
    clipped,
    budgetSpent,
    shownBytes,
    totalBytes: contentBytes(snapshot),
    labels: hiddenLabels,
    labelCount,
  };
}

/**
 * Full view text, at most `maxBytes`: header and label summary within a fixed reserve, then head and tail
 * of the content with an explicit gap marker. Long lines are wrapped, never cut.
 */
export function renderFullView(snapshot, { redact = null, headerLines: header = [], maxBytes = FULL_VIEW_MAX_BYTES } = {}) {
  const ctx = { labelsOnly: false };
  const reserve = Math.min(64 * 1024, Math.floor(maxBytes / 4));
  const fixedBytes = 512;
  const half = Math.floor((maxBytes - reserve) / 2);
  const lineBytes = (l) => Buffer.byteLength(l, 'utf8') + 1;

  const top = [];
  let topBytes = 0;
  const headerBudget = Math.floor((reserve - fixedBytes) / 2);
  let headerCut = false;
  // Header lines stay on one line (the full target URL must be readable as one line) within their budget.
  for (const h of header) {
    let line = '';
    for (const seg of formatSegments(meta(h))) {
      line += seg;
      if (topBytes + lineBytes(line) > headerBudget) { headerCut = true; break; }
    }
    if (headerCut) {
      top.push('… [header cut]');
      topBytes += 16;
      break;
    }
    top.push(line);
    topBytes += lineBytes(line);
  }

  const labels = [];
  let labelBytes = 0;
  const labelBudget = reserve - fixedBytes - topBytes - 128;
  let labelCount = 0;
  const head = [];
  let headBytes = 0;
  let overflow = false;
  let tail = [];
  let tailStart = 0;
  let tailBytes = 0;
  let omittedBytes = 0;
  let omittedLines = 0;
  for (const it of reviewItems(snapshot, redact, ctx)) {
    if (it.kind === 'label') {
      labelCount++;
      if (labels.length < MAX_FULL_VIEW_LABELS) {
        const l = cutItem(it, 160).line;
        if (labelBytes + lineBytes(l) <= labelBudget) {
          labels.push(l);
          labelBytes += lineBytes(l);
        }
      }
    }
    for (const w of wrapItem(it)) {
      const b = lineBytes(w);
      if (!overflow && headBytes + b <= half) {
        head.push(w);
        headBytes += b;
        continue;
      }
      overflow = true;
      tail.push(w);
      tailBytes += b;
      while (tailBytes > half && tailStart < tail.length) {
        const db = lineBytes(tail[tailStart++]);
        tailBytes -= db;
        omittedBytes += db;
        omittedLines++;
      }
      if (tailStart > 4096 && tailStart * 2 > tail.length) {
        tail = tail.slice(tailStart);
        tailStart = 0;
      }
    }
  }
  const out = top;
  if (labelCount > 0) {
    out.push('', `${labelCount} item(s) could not be reviewed:`, ...labels);
    if (labelCount > labels.length) out.push(`… and ${labelCount - labels.length} more`);
  }
  out.push('', UNTRUSTED_BEGIN, ...head);
  if (omittedLines > 0) out.push(`… [gap: ${omittedLines} line(s), ${omittedBytes} bytes omitted] …`);
  for (let i = tailStart; i < tail.length; i++) out.push(tail[i]);
  out.push(UNTRUSTED_END, '');
  return out.join('\n');
}

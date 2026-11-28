import crypto from 'node:crypto';
import { CONTROL_RE } from '../shared/runtime.mjs';

export const GRAPHQL_NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*$/;
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
export const LONE_SURROGATE_RE = /\p{Cs}/u;

export const ALLOWED_GRAPHQL_OPERATIONS = new Set(['query', 'mutation', 'subscription']);
export const FORBIDDEN_GRAPHQL_QUERY_PARAMS = new Set(['query', 'operationname', 'variables', 'extensions']);

export const DEFAULT_MAX_QUERY_BYTES = 65_536;
export const MAX_QUERY_BYTES_LIMIT = 262_144;
export const DEFAULT_MAX_TOKENS = 4_096;
export const MAX_TOKENS_LIMIT = 32_768;
export const DEFAULT_MAX_DEPTH = 32;
export const MAX_DEPTH_LIMIT = 128;

const MAX_VARIABLES_DEPTH = 64;
const MAX_VARIABLES_NODES = 100_000;
const SINGLE_CHAR_PUNCTUATORS = new Set(['!', '$', '&', '(', ')', ':', '=', '@', '[', ']', '{', '|', '}']);
const SDL_START_KEYWORDS = new Set(['schema', 'scalar', 'type', 'interface', 'union', 'enum', 'input', 'directive', 'extend']);
const HEX_DIGIT_RE = /^[0-9A-Fa-f]$/;
const ALLOWED_TOP_LEVEL_PAYLOAD_KEYS = new Set(['query', 'operationName', 'variables']);

export class GraphqlPolicyError extends Error {
  constructor(status, code, message, remediation = '', extra = {}) {
    super(message);
    this.name = 'GraphqlPolicyError';
    this.status = status;
    this.code = code;
    this.remediation = remediation;
    this.extra = extra;
  }
}

function collectRawHeaderValues(headers, rawHeaders, targetLower) {
  const values = [];
  if (Array.isArray(rawHeaders) && rawHeaders.length > 0) {
    for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
      if (String(rawHeaders[i]).toLowerCase() === targetLower) {
        values.push(String(rawHeaders[i + 1]));
      }
    }
    return values;
  }
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === targetLower && v !== undefined) {
        if (Array.isArray(v)) {
          for (const item of v) values.push(String(item));
        } else {
          values.push(String(v));
        }
      }
    }
  }
  return values;
}

export function validateGraphqlTransportHeaders(headers, rawHeaders) {
  const encodings = collectRawHeaderValues(headers, rawHeaders, 'content-encoding');
  if (encodings.length > 0) {
    return {
      ok: false,
      status: 415,
      error: 'graphql_unsupported_encoding',
      reason: 'Request Content-Encoding is forbidden on GraphQL endpoints',
      remediation: 'Send an uncompressed application/json request body.',
    };
  }

  const contentTypes = collectRawHeaderValues(headers, rawHeaders, 'content-type');
  if (contentTypes.length !== 1) {
    return {
      ok: false,
      status: 415,
      error: 'graphql_unsupported_media_type',
      reason: contentTypes.length === 0
        ? 'Missing required Content-Type: application/json header on GraphQL endpoint'
        : 'Duplicate Content-Type headers are forbidden on GraphQL endpoints',
      remediation: 'Send a single Content-Type: application/json header.',
    };
  }

  const rawCt = contentTypes[0];
  if (!rawCt || rawCt.includes(',') || CONTROL_RE.test(rawCt) || /[^\x20-\x7E\t]/.test(rawCt)) {
    return {
      ok: false,
      status: 415,
      error: 'graphql_unsupported_media_type',
      reason: 'Content-Type must be application/json (optional charset=utf-8)',
      remediation: 'Use Content-Type: application/json or application/json; charset=utf-8.',
    };
  }

  const trimOws = (s) => s.replace(/^[ \t]+|[ \t]+$/g, '');
  const parts = rawCt.split(';');
  if (parts.length > 2 || trimOws(parts[0]).toLowerCase() !== 'application/json') {
    return {
      ok: false,
      status: 415,
      error: 'graphql_unsupported_media_type',
      reason: 'Content-Type must be application/json (optional charset=utf-8)',
      remediation: 'Use Content-Type: application/json or application/json; charset=utf-8.',
    };
  }
  if (parts.length === 2) {
    const param = trimOws(parts[1]);
    if (!/^charset=(?:"utf-8"|utf-8)$/i.test(param)) {
      return {
        ok: false,
        status: 415,
        error: 'graphql_unsupported_media_type',
        reason: 'GraphQL Content-Type only permits optional charset=utf-8',
        remediation: 'Use Content-Type: application/json or application/json; charset=utf-8.',
      };
    }
  }
  return { ok: true };
}

function validateVariablesTree(root) {
  const stack = [{ value: root, depth: 0 }];
  let nodes = 0;

  while (stack.length > 0) {
    const { value, depth } = stack.pop();
    if (++nodes > MAX_VARIABLES_NODES) {
      throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL variables exceed maximum complexity limit', 'Reduce variables size.');
    }
    if (depth > MAX_VARIABLES_DEPTH) {
      throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL variables exceed maximum nesting depth', 'Flatten variables object.');
    }
    if (typeof value === 'string') {
      if (LONE_SURROGATE_RE.test(value)) {
        throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL variables must not contain lone UTF-16 surrogates', 'Ensure valid Unicode strings.');
      }
      continue;
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        stack.push({ value: value[i], depth: depth + 1 });
      }
      continue;
    }
    if (value && typeof value === 'object') {
      const keys = Object.keys(value);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (k === '__proto__') {
          throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL variables must not contain "__proto__" keys', 'Remove reserved property names.');
        }
        if (LONE_SURROGATE_RE.test(k)) {
          throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL variable keys must not contain lone UTF-16 surrogates', 'Ensure valid Unicode keys.');
        }
        stack.push({ value: value[k], depth: depth + 1 });
      }
    }
  }
}

const isDigit = (c) => c >= 0x30 && c <= 0x39;
const isNameStart = (c) => c === 0x5F || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A);
const isNameContinue = (c) => isNameStart(c) || isDigit(c);
const isDisallowedSourceChar = (c) => (c < 0x20 && c !== 0x09 && c !== 0x0A && c !== 0x0D) || c === 0x7F;

export function lexGraphql(source, maxTokens = DEFAULT_MAX_TOKENS) {
  if (LONE_SURROGATE_RE.test(source)) {
    throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'GraphQL document must not contain lone UTF-16 surrogates', 'Fix GraphQL syntax.');
  }
  const tokens = [];
  const len = source.length;
  let pos = 0;

  const pushToken = (tok) => {
    tokens.push(tok);
    if (tokens.length > maxTokens) {
      throw new GraphqlPolicyError(400, 'graphql_too_many_tokens', `GraphQL document exceeds maxTokens (${maxTokens})`, 'Simplify the GraphQL query.');
    }
  };

  while (pos < len) {
    const code = source.charCodeAt(pos);

    // Ignored: BOM, Space, Tab, LF, CR, Comma
    if (code === 0xFEFF || code === 0x20 || code === 0x09 || code === 0x0A || code === 0x0D || code === 0x2C) {
      pos++;
      continue;
    }

    // Comment: # until CR/LF/EOF
    if (code === 0x23) {
      pos++;
      while (pos < len) {
        const c = source.charCodeAt(pos);
        if (c === 0x0A || c === 0x0D) break;
        if (isDisallowedSourceChar(c)) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid control character in GraphQL comment', 'Fix GraphQL syntax.');
        }
        pos++;
      }
      continue;
    }

    if (isDisallowedSourceChar(code)) {
      throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid control character in GraphQL document', 'Fix GraphQL syntax.');
    }

    const ch = source[pos];
    if (SINGLE_CHAR_PUNCTUATORS.has(ch)) {
      pushToken({ kind: ch });
      pos++;
      continue;
    }

    // Spread: ...
    if (code === 0x2E) {
      if (source.charCodeAt(pos + 1) === 0x2E && source.charCodeAt(pos + 2) === 0x2E) {
        pushToken({ kind: '...' });
        pos += 3;
        continue;
      }
      throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Unexpected "." in GraphQL document', 'Fix GraphQL syntax.');
    }

    // Name
    if (isNameStart(code)) {
      const start = pos;
      pos++;
      while (pos < len && isNameContinue(source.charCodeAt(pos))) pos++;
      pushToken({ kind: 'Name', value: source.slice(start, pos) });
      continue;
    }

    // IntValue / FloatValue (Spec §2.9.1 / §2.9.2)
    if (code === 0x2D || isDigit(code)) {
      let isFloat = false;
      if (code === 0x2D) pos++;
      if (pos >= len || !isDigit(source.charCodeAt(pos))) {
        throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid number literal in GraphQL document', 'Fix GraphQL syntax.');
      }
      if (source.charCodeAt(pos) === 0x30) {
        pos++;
        if (pos < len && isDigit(source.charCodeAt(pos))) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Leading zeros are forbidden in GraphQL numbers', 'Fix GraphQL syntax.');
        }
      } else {
        pos++;
        while (pos < len && isDigit(source.charCodeAt(pos))) pos++;
      }
      if (pos < len && source.charCodeAt(pos) === 0x2E) {
        isFloat = true;
        pos++;
        if (pos >= len || !isDigit(source.charCodeAt(pos))) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid fractional part in GraphQL float', 'Fix GraphQL syntax.');
        }
        while (pos < len && isDigit(source.charCodeAt(pos))) pos++;
      }
      if (pos < len && (source.charCodeAt(pos) === 0x65 || source.charCodeAt(pos) === 0x45)) {
        isFloat = true;
        pos++;
        if (pos < len && (source.charCodeAt(pos) === 0x2B || source.charCodeAt(pos) === 0x2D)) pos++;
        if (pos >= len || !isDigit(source.charCodeAt(pos))) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid exponent in GraphQL float', 'Fix GraphQL syntax.');
        }
        while (pos < len && isDigit(source.charCodeAt(pos))) pos++;
      }
      if (pos < len && (source.charCodeAt(pos) === 0x2E || isNameStart(source.charCodeAt(pos)))) {
        throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid character immediately following GraphQL number', 'Fix GraphQL syntax.');
      }
      pushToken({ kind: isFloat ? 'Float' : 'Int' });
      continue;
    }

    // StringValue / BlockStringValue (Spec §2.9.4)
    if (code === 0x22) {
      if (source.charCodeAt(pos + 1) === 0x22 && source.charCodeAt(pos + 2) === 0x22) {
        // BlockString: ONLY \""" is an escape; \\ is NOT an escape
        pos += 3;
        let closed = false;
        while (pos < len) {
          const c = source.charCodeAt(pos);
          if (isDisallowedSourceChar(c)) {
            throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid control character in GraphQL block string', 'Fix GraphQL syntax.');
          }
          if (
            c === 0x5C &&
            source.charCodeAt(pos + 1) === 0x22 &&
            source.charCodeAt(pos + 2) === 0x22 &&
            source.charCodeAt(pos + 3) === 0x22
          ) {
            pos += 4;
            continue;
          }
          if (c === 0x22 && source.charCodeAt(pos + 1) === 0x22 && source.charCodeAt(pos + 2) === 0x22) {
            pos += 3;
            closed = true;
            break;
          }
          pos++;
        }
        if (!closed) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Unterminated GraphQL block string', 'Fix GraphQL syntax.');
        }
        pushToken({ kind: 'String' });
        continue;
      }

      // Single-line String
      pos++;
      let closed = false;
      while (pos < len) {
        const c = source.charCodeAt(pos);
        if (c === 0x0A || c === 0x0D) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Unterminated GraphQL string literal', 'Fix GraphQL syntax.');
        }
        if (isDisallowedSourceChar(c)) {
          throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid control character in GraphQL string', 'Fix GraphQL syntax.');
        }
        if (c === 0x22) {
          pos++;
          closed = true;
          break;
        }
        if (c === 0x5C) {
          pos++;
          if (pos >= len) {
            throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Unterminated escape in GraphQL string', 'Fix GraphQL syntax.');
          }
          const esc = source[pos];
          if (esc === '"' || esc === '\\' || esc === '/' || esc === 'b' || esc === 'f' || esc === 'n' || esc === 'r' || esc === 't') {
            pos++;
          } else if (esc === 'u') {
            pos++;
            if (pos < len && source[pos] === '{') {
              pos++;
              const hexStart = pos;
              while (pos < len && HEX_DIGIT_RE.test(source[pos])) pos++;
              if (pos === hexStart || pos >= len || source[pos] !== '}') {
                throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid \\u{...} escape in GraphQL string', 'Fix GraphQL syntax.');
              }
              const cp = Number.parseInt(source.slice(hexStart, pos), 16);
              if (!Number.isFinite(cp) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
                throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid Unicode scalar value in GraphQL string', 'Fix GraphQL syntax.');
              }
              pos++;
            } else {
              if (pos + 4 > len) {
                throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Incomplete \\uXXXX escape in GraphQL string', 'Fix GraphQL syntax.');
              }
              const hex = source.slice(pos, pos + 4);
              if (!/^[0-9A-Fa-f]{4}$/.test(hex)) {
                throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid \\uXXXX escape in GraphQL string', 'Fix GraphQL syntax.');
              }
              const unit = Number.parseInt(hex, 16);
              pos += 4;
              if (unit >= 0xDC00 && unit <= 0xDFFF) {
                throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Lone low surrogate escape in GraphQL string', 'Fix GraphQL syntax.');
              }
              if (unit >= 0xD800 && unit <= 0xDBFF) {
                if (pos + 6 > len || source[pos] !== '\\' || source[pos + 1] !== 'u') {
                  throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Lone high surrogate escape in GraphQL string', 'Fix GraphQL syntax.');
                }
                const lowHex = source.slice(pos + 2, pos + 6);
                if (!/^[0-9A-Fa-f]{4}$/.test(lowHex)) {
                  throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid surrogate pair escape in GraphQL string', 'Fix GraphQL syntax.');
                }
                const lowUnit = Number.parseInt(lowHex, 16);
                if (lowUnit < 0xDC00 || lowUnit > 0xDFFF) {
                  throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Invalid surrogate pair escape in GraphQL string', 'Fix GraphQL syntax.');
                }
                pos += 6;
              }
            }
          } else {
            throw new GraphqlPolicyError(400, 'graphql_syntax_error', `Invalid escape sequence \\${esc} in GraphQL string`, 'Fix GraphQL syntax.');
          }
          continue;
        }
        pos++;
      }
      if (!closed) {
        throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Unterminated GraphQL string literal', 'Fix GraphQL syntax.');
      }
      pushToken({ kind: 'String' });
      continue;
    }

    throw new GraphqlPolicyError(400, 'graphql_syntax_error', 'Unexpected character in GraphQL document', 'Fix GraphQL syntax.');
  }

  return tokens;
}

export function parseExecutableDocument(tokens, maxDepth = DEFAULT_MAX_DEPTH) {
  let idx = 0;
  const peek = () => tokens[idx];
  const next = () => tokens[idx++];

  const syntaxErr = (msg) => new GraphqlPolicyError(400, 'graphql_syntax_error', msg, 'Fix GraphQL syntax.');
  const depthErr = () => new GraphqlPolicyError(400, 'graphql_max_depth_exceeded', `GraphQL document exceeds maxDepth (${maxDepth})`, 'Reduce query nesting depth.');

  function expect(kind) {
    const tok = next();
    if (!tok || tok.kind !== kind) throw syntaxErr(`Expected "${kind}" in GraphQL document`);
    return tok;
  }

  function expectName() {
    const tok = next();
    if (!tok || tok.kind !== 'Name') throw syntaxErr('Expected GraphQL Name');
    return tok.value;
  }

  function parseValue(depth, isConst) {
    if (depth > maxDepth) throw depthErr();
    const tok = peek();
    if (!tok) throw syntaxErr('Unexpected end of GraphQL value');
    if (tok.kind === '$') {
      if (isConst) throw syntaxErr('Variables are not allowed in constant GraphQL values');
      next();
      expectName();
      return;
    }
    if (tok.kind === 'Int' || tok.kind === 'Float' || tok.kind === 'String' || tok.kind === 'Name') {
      next();
      return;
    }
    if (tok.kind === '[') {
      next();
      while (peek() && peek().kind !== ']') {
        parseValue(depth + 1, isConst);
      }
      expect(']');
      return;
    }
    if (tok.kind === '{') {
      next();
      while (peek() && peek().kind !== '}') {
        expectName();
        expect(':');
        parseValue(depth + 1, isConst);
      }
      expect('}');
      return;
    }
    throw syntaxErr(`Unexpected token "${tok.kind}" in GraphQL value`);
  }

  function parseArguments(depth, isConst) {
    expect('(');
    if (!peek() || peek().kind === ')') throw syntaxErr('Empty GraphQL argument list is invalid');
    while (peek() && peek().kind !== ')') {
      expectName();
      expect(':');
      parseValue(depth + 1, isConst);
    }
    expect(')');
  }

  function parseDirectives(depth, isConst) {
    while (peek()?.kind === '@') {
      next();
      expectName();
      if (peek()?.kind === '(') parseArguments(depth, isConst);
    }
  }

  function parseType(depth) {
    if (depth > maxDepth) throw depthErr();
    if (peek()?.kind === '[') {
      next();
      parseType(depth + 1);
      expect(']');
    } else {
      expectName();
    }
    if (peek()?.kind === '!') next();
  }

  function parseVariableDefinitions() {
    expect('(');
    if (!peek() || peek().kind === ')') throw syntaxErr('Empty GraphQL variable definitions are invalid');
    while (peek() && peek().kind !== ')') {
      expect('$');
      expectName();
      expect(':');
      parseType(1);
      if (peek()?.kind === '=') {
        next();
        parseValue(1, true);
      }
      parseDirectives(1, true);
    }
    expect(')');
  }

  function parseSelectionSet(depth) {
    if (depth > maxDepth) throw depthErr();
    expect('{');
    if (!peek() || peek().kind === '}') throw syntaxErr('Empty GraphQL selection set is invalid');
    const selections = [];
    while (peek() && peek().kind !== '}') {
      if (peek().kind === '...') {
        next();
        const after = peek();
        if (after?.kind === 'Name' && after.value !== 'on') {
          const name = next().value;
          parseDirectives(depth, false);
          selections.push({ kind: 'FragmentSpread', name });
        } else {
          if (after?.kind === 'Name' && after.value === 'on') {
            next();
            expectName();
          }
          parseDirectives(depth, false);
          const selectionSet = parseSelectionSet(depth + 1);
          selections.push({ kind: 'InlineFragment', selectionSet });
        }
      } else {
        const first = expectName();
        let name = first;
        if (peek()?.kind === ':') {
          next();
          name = expectName();
        }
        if (peek()?.kind === '(') parseArguments(depth, false);
        parseDirectives(depth, false);
        const selectionSet = peek()?.kind === '{' ? parseSelectionSet(depth + 1) : null;
        selections.push({ kind: 'Field', name, selectionSet });
      }
    }
    expect('}');
    return selections;
  }

  const operations = [];
  const operationNames = new Set();
  const fragments = new Map();

  while (idx < tokens.length) {
    const tok = peek();
    if (tok.kind === '{') {
      const selectionSet = parseSelectionSet(1);
      operations.push({ operation: 'query', name: null, selectionSet });
      continue;
    }
    if (tok.kind === 'Name') {
      if (tok.value === 'query' || tok.value === 'mutation' || tok.value === 'subscription') {
        const operation = next().value;
        let name = null;
        if (peek()?.kind === 'Name') {
          name = next().value;
          if (operationNames.has(name)) {
            throw new GraphqlPolicyError(400, 'graphql_duplicate_operation', `Duplicate GraphQL operation name "${name}"`, 'Use unique operation names.');
          }
          operationNames.add(name);
        }
        if (peek()?.kind === '(') parseVariableDefinitions();
        parseDirectives(1, false);
        const selectionSet = parseSelectionSet(1);
        operations.push({ operation, name, selectionSet });
        continue;
      }
      if (tok.value === 'fragment') {
        next();
        const fragName = expectName();
        if (fragName === 'on') throw syntaxErr('Fragment name cannot be "on"');
        const onTok = next();
        if (!onTok || onTok.kind !== 'Name' || onTok.value !== 'on') throw syntaxErr('Expected "on" in fragment definition');
        expectName();
        parseDirectives(1, false);
        const selectionSet = parseSelectionSet(1);
        if (fragments.has(fragName)) {
          throw new GraphqlPolicyError(400, 'graphql_duplicate_fragment', `Duplicate GraphQL fragment "${fragName}"`, 'Use unique fragment names.');
        }
        fragments.set(fragName, { name: fragName, selectionSet });
        continue;
      }
      if (SDL_START_KEYWORDS.has(tok.value)) {
        throw new GraphqlPolicyError(400, 'graphql_sdl_forbidden', 'GraphQL schema/type-system definitions are forbidden', 'Send executable operations only.');
      }
      throw syntaxErr(`Unexpected top-level token "${tok.value}" in GraphQL document`);
    }
    if (tok.kind === 'String') {
      throw new GraphqlPolicyError(400, 'graphql_sdl_forbidden', 'GraphQL schema/type-system descriptions are forbidden', 'Send executable operations only.');
    }
    throw syntaxErr(`Unexpected top-level token "${tok.kind}" in GraphQL document`);
  }

  return { operations, fragments };
}

function collectReferencedFragments(rootSelectionSet) {
  const refs = new Set();
  const stack = [rootSelectionSet];
  while (stack.length > 0) {
    const selSet = stack.pop();
    for (let i = 0; i < selSet.length; i++) {
      const sel = selSet[i];
      if (sel.kind === 'FragmentSpread') {
        refs.add(sel.name);
      } else if (sel.kind === 'InlineFragment') {
        stack.push(sel.selectionSet);
      } else if (sel.kind === 'Field' && sel.selectionSet) {
        stack.push(sel.selectionSet);
      }
    }
  }
  return Array.from(refs);
}

function validateFragmentsGraph(operations, fragments) {
  // 1. Validate all spreads in operations reference defined fragments
  for (let i = 0; i < operations.length; i++) {
    const refs = collectReferencedFragments(operations[i].selectionSet);
    for (const ref of refs) {
      if (!fragments.has(ref)) {
        throw new GraphqlPolicyError(400, 'graphql_unknown_fragment', `Undefined GraphQL fragment "${ref}"`, 'Define all referenced fragments.');
      }
    }
  }

  // 2. Build adjacency list for fragments and check undefined spreads
  const adj = new Map();
  for (const [name, frag] of fragments.entries()) {
    const refs = collectReferencedFragments(frag.selectionSet);
    for (const ref of refs) {
      if (!fragments.has(ref)) {
        throw new GraphqlPolicyError(400, 'graphql_unknown_fragment', `Undefined GraphQL fragment "${ref}"`, 'Define all referenced fragments.');
      }
    }
    adj.set(name, refs);
  }

  // 3. Iterative 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=visited)
  const color = new Map();
  for (const startName of fragments.keys()) {
    if ((color.get(startName) ?? 0) !== 0) continue;
    color.set(startName, 1);
    const dfsStack = [{ name: startName, idx: 0 }];
    while (dfsStack.length > 0) {
      const top = dfsStack[dfsStack.length - 1];
      const neighbors = adj.get(top.name) || [];
      if (top.idx < neighbors.length) {
        const nextName = neighbors[top.idx++];
        const c = color.get(nextName) ?? 0;
        if (c === 1) {
          throw new GraphqlPolicyError(400, 'graphql_fragment_cycle', `Cyclic GraphQL fragment spread involving "${nextName}"`, 'Remove circular fragment references.');
        }
        if (c === 0) {
          color.set(nextName, 1);
          dfsStack.push({ name: nextName, idx: 0 });
        }
      } else {
        color.set(top.name, 2);
        dfsStack.pop();
      }
    }
  }
}

function extractRootFields(selectedOp, fragments) {
  const rootFields = [];
  const seenFields = new Set();
  const visitedFrags = new Set();
  const stack = [];
  for (let i = selectedOp.selectionSet.length - 1; i >= 0; i--) {
    stack.push(selectedOp.selectionSet[i]);
  }

  while (stack.length > 0) {
    const sel = stack.pop();
    if (sel.kind === 'Field') {
      if (!seenFields.has(sel.name)) {
        seenFields.add(sel.name);
        rootFields.push(sel.name);
      }
    } else if (sel.kind === 'InlineFragment') {
      for (let i = sel.selectionSet.length - 1; i >= 0; i--) {
        stack.push(sel.selectionSet[i]);
      }
    } else if (sel.kind === 'FragmentSpread') {
      if (!visitedFrags.has(sel.name)) {
        visitedFrags.add(sel.name);
        const fragSet = fragments.get(sel.name).selectionSet;
        for (let i = fragSet.length - 1; i >= 0; i--) {
          stack.push(fragSet[i]);
        }
      }
    }
  }

  return rootFields;
}

function assertNoIntrospection(selectedOp, fragments) {
  const visitedFrags = new Set();
  const stack = [selectedOp.selectionSet];

  while (stack.length > 0) {
    const selSet = stack.pop();
    for (let i = 0; i < selSet.length; i++) {
      const sel = selSet[i];
      if (sel.kind === 'Field') {
        if (sel.name.startsWith('__') && sel.name !== '__typename') {
          throw new GraphqlPolicyError(
            403,
            'graphql_introspection_denied',
            `GraphQL introspection field "${sel.name}" is denied by binding policy`,
            'Remove introspection fields or enable policy.graphql.allowIntrospection.',
          );
        }
        if (sel.selectionSet) stack.push(sel.selectionSet);
      } else if (sel.kind === 'InlineFragment') {
        stack.push(sel.selectionSet);
      } else if (sel.kind === 'FragmentSpread') {
        if (!visitedFrags.has(sel.name)) {
          visitedFrags.add(sel.name);
          stack.push(fragments.get(sel.name).selectionSet);
        }
      }
    }
  }
}

export function evaluateGraphqlRequest(reqBody, graphqlPolicy) {
  let rawText;
  try {
    rawText = new TextDecoder('utf-8', { fatal: true }).decode(reqBody);
  } catch {
    throw new GraphqlPolicyError(400, 'graphql_invalid_json', 'GraphQL request body is not valid UTF-8', 'Send valid UTF-8 JSON.');
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new GraphqlPolicyError(400, 'graphql_invalid_json', 'GraphQL request body must be valid JSON', 'Send a valid JSON object with a "query" field.');
  }

  if (Array.isArray(parsed)) {
    throw new GraphqlPolicyError(400, 'graphql_batch_not_allowed', 'Batched GraphQL array requests are forbidden', 'Send a single GraphQL JSON object.');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL request body must be a JSON object', 'Send a JSON object with a "query" field.');
  }
  if (Object.hasOwn(parsed, 'extensions')) {
    throw new GraphqlPolicyError(400, 'graphql_extensions_forbidden', 'GraphQL "extensions" field is forbidden', 'Remove "extensions" from the request payload.');
  }
  for (const key of Object.keys(parsed)) {
    if (!ALLOWED_TOP_LEVEL_PAYLOAD_KEYS.has(key)) {
      throw new GraphqlPolicyError(400, 'graphql_invalid_payload', `Unknown top-level GraphQL JSON key "${key}"`, 'Only "query", "operationName", and "variables" are allowed.');
    }
  }

  const { query, operationName, variables } = parsed;
  if (typeof query !== 'string' || query.length === 0) {
    throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL "query" must be a non-empty string', 'Provide a GraphQL query string.');
  }
  const queryBytes = Buffer.byteLength(query, 'utf8');
  if (queryBytes > graphqlPolicy.maxQueryBytes) {
    throw new GraphqlPolicyError(
      413,
      'graphql_query_too_large',
      `GraphQL query (${queryBytes} bytes) exceeds maxQueryBytes (${graphqlPolicy.maxQueryBytes})`,
      'Reduce the GraphQL query size.',
    );
  }
  if (LONE_SURROGATE_RE.test(query)) {
    throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL "query" must not contain lone UTF-16 surrogates', 'Ensure valid Unicode.');
  }

  if (operationName !== undefined && operationName !== null) {
    if (typeof operationName !== 'string' || LONE_SURROGATE_RE.test(operationName) || !GRAPHQL_NAME_RE.test(operationName)) {
      throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL "operationName" must be a valid GraphQL Name', 'Use a valid operationName.');
    }
  }

  if (variables !== undefined && variables !== null) {
    if (typeof variables !== 'object' || Array.isArray(variables)) {
      throw new GraphqlPolicyError(400, 'graphql_invalid_payload', 'GraphQL "variables" must be a JSON object', 'Pass variables as a JSON object.');
    }
    validateVariablesTree(variables);
  }

  const documentHash = crypto.createHash('sha256').update(Buffer.from(query, 'utf8')).digest('hex');
  if (graphqlPolicy.trustedDocumentSet && !graphqlPolicy.trustedDocumentSet.has(documentHash)) {
    throw new GraphqlPolicyError(
      403,
      'graphql_untrusted_document',
      `GraphQL document SHA-256 (${documentHash}) is not in policy.graphql.trustedDocuments`,
      'Use an approved trusted document or add its SHA-256 hash to hosts.json.',
      { graphql: { operationType: null, operationName: operationName ?? null, rootFields: [], documentHash } },
    );
  }

  const tokens = lexGraphql(query, graphqlPolicy.maxTokens);
  const { operations, fragments } = parseExecutableDocument(tokens, graphqlPolicy.maxDepth);

  if (operations.length === 0) {
    throw new GraphqlPolicyError(400, 'graphql_no_operations', 'GraphQL document contains no executable operations', 'Include an executable query or mutation.');
  }
  if (operations.length > 1 && operations.some((op) => op.name === null)) {
    throw new GraphqlPolicyError(
      400,
      'graphql_anonymous_operation_not_alone',
      'Anonymous GraphQL operations are not allowed in multi-operation documents',
      'Name all operations when sending multiple operations.',
    );
  }

  let selectedOp;
  if (operationName === undefined || operationName === null) {
    if (operations.length > 1) {
      throw new GraphqlPolicyError(
        400,
        'graphql_ambiguous_operation',
        'Multiple GraphQL operations present without "operationName"',
        'Specify "operationName" in the request payload.',
      );
    }
    selectedOp = operations[0];
  } else {
    selectedOp = operations.find((op) => op.name === operationName);
    if (!selectedOp) {
      throw new GraphqlPolicyError(
        400,
        'graphql_unknown_operation',
        `GraphQL operation "${operationName}" not found in document`,
        'Ensure "operationName" matches a named operation in the query.',
      );
    }
  }

  validateFragmentsGraph(operations, fragments);

  const rootFields = extractRootFields(selectedOp, fragments);
  const auditInfo = {
    operationType: selectedOp.operation,
    operationName: selectedOp.name,
    rootFields: rootFields.slice(0, 16),
    totalRootFields: rootFields.length,
    documentHash,
  };

  if (!graphqlPolicy.allowIntrospection) {
    try {
      assertNoIntrospection(selectedOp, fragments);
    } catch (err) {
      if (err instanceof GraphqlPolicyError) {
        err.extra = { ...err.extra, graphql: auditInfo };
      }
      throw err;
    }
  }

  if (!graphqlPolicy.allowOperationSet.has(selectedOp.operation)) {
    throw new GraphqlPolicyError(
      403,
      'graphql_operation_denied',
      `GraphQL operation type "${selectedOp.operation}" is denied by binding policy`,
      'Verify policy.graphql.allowOperations in hosts.json.',
      { graphql: auditInfo },
    );
  }

  if (selectedOp.operation === 'mutation') {
    if (rootFields.length === 0) {
      throw new GraphqlPolicyError(403, 'graphql_mutation_denied', 'GraphQL mutation has no resolvable root fields', 'Provide valid mutation fields.', { graphql: auditInfo });
    }
    for (const field of rootFields) {
      if (graphqlPolicy.denyMutationSet.has(field)) {
        throw new GraphqlPolicyError(
          403,
          'graphql_mutation_denied',
          `GraphQL mutation field "${field}" is denied by policy.graphql.denyMutations`,
          'Verify policy.graphql.denyMutations in hosts.json.',
          { graphql: auditInfo },
        );
      }
      if (graphqlPolicy.allowMutationSet && !graphqlPolicy.allowMutationSet.has(field)) {
        throw new GraphqlPolicyError(
          403,
          'graphql_mutation_denied',
          `GraphQL mutation field "${field}" is not in policy.graphql.allowMutations`,
          'Verify policy.graphql.allowMutations in hosts.json.',
          { graphql: auditInfo },
        );
      }
    }
  }

  const canonical = { query };
  if (operationName !== undefined && operationName !== null) canonical.operationName = operationName;
  if (variables !== undefined && variables !== null) canonical.variables = variables;
  const canonicalBody = Buffer.from(JSON.stringify(canonical), 'utf8');

  return {
    ok: true,
    operationType: selectedOp.operation,
    operationName: selectedOp.name,
    rootFields,
    documentHash,
    canonicalBody,
    auditInfo,
  };
}

import { asciiLower, splitPattern } from '../proxy/url-guards.mjs';

// ADR-0015 §2: containment and intersection over the `matchSegments` grammar (src/proxy/router.mjs):
// `*` matches exactly one segment, `**` zero or more, anything else is a literal segment.
// Both checks are exact decision procedures; on any internal limit they answer the safe way
// (containment -> false, intersection -> true).

const MAX_EXPLORED_STATES = 20_000;
const FRESH = Symbol('fresh-segment');

class BudgetExceeded extends Error {}

function toSegments(p) {
  return Array.isArray(p) ? p : splitPattern(p);
}

/** Union NFA over several patterns. A state is `${patternIndex}:${position}`. */
function makeUnionNfa(patterns) {
  const pats = patterns.map(toSegments);
  const closure = (states) => {
    const out = new Set(states);
    const stack = [...out];
    while (stack.length) {
      const s = stack.pop();
      const [pi, k] = s.split(':').map(Number);
      if (pats[pi][k] === '**') {
        const next = `${pi}:${k + 1}`;
        if (!out.has(next)) { out.add(next); stack.push(next); }
      }
    }
    return out;
  };
  const start = closure(pats.map((_, i) => `${i}:0`));
  const step = (states, sym) => {
    const out = new Set();
    for (const s of states) {
      const [pi, k] = s.split(':').map(Number);
      const tok = pats[pi][k];
      if (tok === undefined) continue;
      if (tok === '**') out.add(s);
      else if (tok === '*' || tok === sym) out.add(`${pi}:${k + 1}`);
    }
    return closure(out);
  };
  const accepting = (states) => {
    for (const s of states) {
      const [pi, k] = s.split(':').map(Number);
      if (k === pats[pi].length) return true;
    }
    return false;
  };
  const literals = new Set();
  for (const p of pats) for (const tok of p) if (tok !== '*' && tok !== '**') literals.add(tok);
  // Any segment that is not a literal of the union behaves like FRESH, so these symbols represent every segment.
  const alphabet = [...literals, FRESH];
  return { start, step, accepting, alphabet };
}

const keyOf = (states) => [...states].sort().join('|');

/**
 * True only if every request path matched by `pattern` is matched by at least one of `patterns`
 * (case-sensitive, like `allow` matching). Unprovable -> false.
 */
export function patternCoveredBy(pattern, patterns) {
  if (!patterns.length) return false;
  try {
    const a = toSegments(pattern);
    const nfa = makeUnionNfa(patterns);
    const memo = new Map();
    let explored = 0;
    const check = (i, states) => {
      if (states.size === 0) return false;
      const memoKey = `${i}#${keyOf(states)}`;
      if (memo.has(memoKey)) return memo.get(memoKey);
      if (++explored > MAX_EXPLORED_STATES) throw new BudgetExceeded();
      memo.set(memoKey, true); // co-inductive guard; only reachable through `**` loops, which are expanded below
      let result;
      if (i === a.length) {
        result = nfa.accepting(states);
      } else if (a[i] === '*') {
        result = nfa.alphabet.every((sym) => check(i + 1, nfa.step(states, sym)));
      } else if (a[i] === '**') {
        const seen = new Map([[keyOf(states), states]]);
        const queue = [states];
        while (queue.length) {
          const cur = queue.shift();
          for (const sym of nfa.alphabet) {
            const next = nfa.step(cur, sym);
            const k = keyOf(next);
            if (!seen.has(k)) {
              if (seen.size > MAX_EXPLORED_STATES) throw new BudgetExceeded();
              seen.set(k, next);
              queue.push(next);
            }
          }
        }
        result = [...seen.values()].every((s) => check(i + 1, s));
      } else {
        result = check(i + 1, nfa.step(states, a[i]));
      }
      memo.set(memoKey, result);
      return result;
    };
    return check(0, nfa.start);
  } catch {
    return false;
  }
}

/**
 * True if some request path may match both patterns. Segments are compared ASCII-lower-cased, like `deny`
 * matching. Unprovable -> true.
 */
export function patternsIntersect(p1, p2) {
  try {
    const a = toSegments(p1).map(asciiLower);
    const b = toSegments(p2).map(asciiLower);
    const seen = new Set();
    const stack = [[0, 0]];
    const push = (i, j) => {
      const k = `${i}:${j}`;
      if (seen.has(k)) return;
      if (seen.size > MAX_EXPLORED_STATES) throw new BudgetExceeded();
      seen.add(k);
      stack.push([i, j]);
    };
    seen.add('0:0');
    const compatible = (x, y) => x === '*' || x === '**' || y === '*' || y === '**' || x === y;
    while (stack.length) {
      const [i, j] = stack.pop();
      if (i === a.length && j === b.length) return true;
      // `**` may match zero segments.
      if (a[i] === '**') push(i + 1, j);
      if (b[j] === '**') push(i, j + 1);
      if (i < a.length && j < b.length && compatible(a[i], b[j])) {
        // Consume one segment on both sides; `**` may stay to consume more.
        push(a[i] === '**' ? i : i + 1, b[j] === '**' ? j : j + 1);
      }
    }
    return false;
  } catch {
    return true;
  }
}

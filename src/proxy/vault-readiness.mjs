// Cache-only readiness peek for GET /__ready (ADR-0010). Reads in-memory state only: it must never
// call a provider, fetch, the confirmation manager, or any credential-resolution path.
export function createReadinessPeek({ now, positiveCache, negativeCache, loginRequired, cookieJar }) {
  function peekReadiness(binding) {
    const t = now();
    const id = binding.id;
    if (binding.auth?.type === 'cookie') {
      if (cookieJar.hasValidSession(id, binding.origin, binding.auth.login?.requiredCookies ?? [])) {
        return { ready: true, state: 'warm' };
      }
    } else {
      const cached = positiveCache.get(id);
      if (cached && t < cached.expiresAt) return { ready: true, state: 'warm' };
    }
    const neg = negativeCache.get(id);
    if (neg && t < neg.expiresAt) return { ready: false, error: neg.error };
    const marker = loginRequired.get(id);
    if (marker) return { ready: false, error: marker };
    return { ready: true, state: 'cold' };
  }
  return { peekReadiness };
}

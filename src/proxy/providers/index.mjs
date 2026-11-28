import { onePasswordProvider } from './1password.mjs';

export const PROVIDERS = Object.freeze(
  Object.assign(Object.create(null), {
    '1password': onePasswordProvider,
  }),
);

export function getProvider(id, providers = PROVIDERS) {
  if (typeof id !== 'string' || !id || !providers || typeof providers !== 'object' || Array.isArray(providers)) return null;
  return Object.hasOwn(providers, id) ? providers[id] : null;
}

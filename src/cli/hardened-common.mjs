export const HARDENED_LAUNCHD_LABEL = 'com.skill-auth-proxy.daemon';
export const DEFAULT_HARDENED_PREFIX = '/usr/local';
export const DEFAULT_PLIST_DIR = '/Library/LaunchAgents';

export const USERNAME_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,63}$/;
export const DARWIN_USER_TEMP_RE = /^\/private\/var\/folders\/[^/]+\/[^/]+\/T\/?$/;
export const XML_ILLEGAL_CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\uFFFE\uFFFF]/;

export function makeCodedError(code, message, { remediation = '', exitCode = 1 } = {}) {
  return Object.assign(new Error(message), { code, remediation, exitCode });
}

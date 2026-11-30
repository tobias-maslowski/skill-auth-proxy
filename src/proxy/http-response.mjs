export function sendJson(res, status, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    ...extraHeaders,
  });
  res.end(body);
}

export const sendProxyError = (res, status, error, reason, remediation = '', extra = {}) =>
  sendJson(res, status, { error, reason, status, remediation, ...extra }, { 'x-skill-proxy-error': '1' });

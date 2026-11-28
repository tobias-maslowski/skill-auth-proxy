import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createProxyServer, parseServeArgs, runProxyDaemon } from './daemon.mjs';

export { createProxyServer, parseServeArgs, runProxyDaemon };

const isMain = process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  await runProxyDaemon(process.argv.slice(2));
}

// Loads the vendored ethers build in Node (the browser uses window.ethers from the same file).
import { createRequire } from 'node:module';
import { webcrypto } from 'node:crypto';

// ethers v5 looks for crypto.getRandomValues on self/window/global; make sure it is found on every Node version.
if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}
if (typeof globalThis.self === 'undefined') globalThis.self = globalThis;

const require = createRequire(import.meta.url);
const lib = require('../public/vendor/ethers.umd.min.js');
export const ethers = lib.ethers || lib;

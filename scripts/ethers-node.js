// Loads the vendored ethers build in Node (the browser uses window.ethers from the same file).
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const lib = require('../public/vendor/ethers.umd.min.js');
export const ethers = lib.ethers || lib;

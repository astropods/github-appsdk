#!/usr/bin/env node
/** `github-appsdk keygen` prints a new key for `encryptedFileStore`. */

import { generateStoreKey } from './secrets.js';

if (process.argv[2] === 'keygen') {
  process.stdout.write(`${generateStoreKey()}\n`);
} else {
  process.stderr.write('usage: github-appsdk keygen\n  Prints a new secret store key. Keep it as a secret.\n');
  process.exit(2);
}

/**
 * The app's own JWT, signed with its private key. GitHub accepts it on the
 * /app endpoints: reading the app, finding an installation, and minting an
 * installation token. It is valid for at most ten minutes.
 */

import { createPrivateKey, createSign, type KeyObject } from 'node:crypto';

/** GitHub rejects a JWT that lives longer than ten minutes. */
const JWT_LIFETIME_SECONDS = 9 * 60;
/** Backdated so a clock a little ahead of GitHub's is still accepted. */
const CLOCK_SKEW_SECONDS = 60;

/**
 * Accepts a private key as GitHub hands it out, or as it survives an
 * environment variable: with literal `\n` escapes, surrounding quotes, or
 * Windows line endings. Throws when what is left is not a PEM private key, so a
 * mangled secret fails at startup and not on the first API call.
 */
export function normalizePrivateKey(raw: string): string {
  let pem = raw.trim();
  if ((pem.startsWith('"') && pem.endsWith('"')) || (pem.startsWith("'") && pem.endsWith("'"))) {
    pem = pem.slice(1, -1);
  }
  pem = pem.replace(/\\n/g, '\n').replace(/\r\n/g, '\n').trim();
  if (!/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(pem)) {
    throw new Error('the GitHub App private key is not a PEM private key');
  }
  try {
    createPrivateKey(pem);
  } catch (err) {
    throw new Error(
      `the GitHub App private key could not be read: ${err instanceof Error ? err.message : err}`,
    );
  }
  return `${pem}\n`;
}

const b64url = (value: string | Buffer) => Buffer.from(value).toString('base64url');

/** Signs the RS256 JWT GitHub expects from an app, issued by its client ID (or app ID). */
export function appJwt(
  /** The app's client ID (GitHub recommends it) or its app ID. */
  issuer: string,
  privateKey: string | KeyObject,
  nowSeconds = Math.floor(Date.now() / 1000),
): string {
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64url(
    JSON.stringify({
      iat: nowSeconds - CLOCK_SKEW_SECONDS,
      exp: nowSeconds + JWT_LIFETIME_SECONDS,
      iss: issuer,
    }),
  );
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${b64url(signer.sign(privateKey))}`;
}

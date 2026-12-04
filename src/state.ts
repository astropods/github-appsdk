/**
 * The `state` the setup page sends to GitHub and gets back on the callback. It
 * is signed with a secret only this deployment holds and expires with GitHub's
 * own one-hour limit on the manifest flow, so a callback can't be forged to
 * hand the deployment someone else's app.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/** GitHub requires the manifest flow to finish within an hour. */
export const STATE_TTL_MS = 60 * 60 * 1000;

export const newStateSecret = (): string => randomBytes(32).toString('base64url');

const sign = (secret: string, payload: string) =>
  createHmac('sha256', secret).update(payload).digest('base64url');

export function signState(secret: string, nowMs = Date.now()): string {
  const payload = Buffer.from(
    JSON.stringify({ n: randomBytes(12).toString('base64url'), e: nowMs + STATE_TTL_MS }),
  ).toString('base64url');
  return `${payload}.${sign(secret, payload)}`;
}

export function verifyState(secret: string, state: string | null, nowMs = Date.now()): boolean {
  if (!state) return false;
  const [payload, signature, extra] = state.split('.');
  if (!payload || !signature || extra !== undefined) return false;
  const expected = Buffer.from(sign(secret, payload));
  const given = Buffer.from(signature);
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return false;
  try {
    const { e } = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { e?: number };
    return typeof e === 'number' && nowMs <= e;
  } catch {
    return false;
  }
}

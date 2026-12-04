/**
 * The `state` the SDK sends to GitHub and gets back on a callback. It is
 * signed with a secret only this deployment holds and it expires, so a
 * callback can't be forged. A setup state and a sign-in state carry different
 * claims, so one can't be passed off as the other.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/** GitHub requires the manifest flow to finish within an hour. */
export const STATE_TTL_MS = 60 * 60 * 1000;

export const newStateSecret = (): string => randomBytes(32).toString('base64url');

const sign = (secret: string, payload: string) =>
  createHmac('sha256', secret).update(payload).digest('base64url');

export interface StateClaims {
  /** Purpose: absent for setup, `user` for a person's sign-in. */
  p?: 'user';
  /** For sign-in: the caller's key for the person. */
  k?: string;
}

export interface StatePayload extends StateClaims {
  /** A random nonce, so each state is distinct. */
  n: string;
  /** Expiry, in milliseconds since the epoch. */
  e: number;
}

export function signState(
  secret: string,
  nowMs = Date.now(),
  claims: StateClaims = {},
  ttlMs = STATE_TTL_MS,
): string {
  const body: StatePayload = { ...claims, n: randomBytes(12).toString('base64url'), e: nowMs + ttlMs };
  const payload = Buffer.from(JSON.stringify(body)).toString('base64url');
  return `${payload}.${sign(secret, payload)}`;
}

/** The claims of a state this deployment signed and that has not expired, or null. */
export function readState(secret: string, state: string | null, nowMs = Date.now()): StatePayload | null {
  if (!state) return null;
  const [payload, signature, extra] = state.split('.');
  if (!payload || !signature || extra !== undefined) return null;
  const expected = Buffer.from(sign(secret, payload));
  const given = Buffer.from(signature);
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null;
  try {
    const body = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as StatePayload;
    return typeof body.e === 'number' && typeof body.n === 'string' && nowMs <= body.e ? body : null;
  } catch {
    return null;
  }
}

/** True for a valid setup state. A sign-in state is not one. */
export function verifyState(secret: string, state: string | null, nowMs = Date.now()): boolean {
  const body = readState(secret, state, nowMs);
  return body !== null && body.p === undefined;
}

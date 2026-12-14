import { generateKeyPairSync } from 'node:crypto';

export const keys = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

export interface Call {
  method: string;
  path: string;
  auth: string | null;
  body: Record<string, unknown> | null;
}

type Reply = { status?: number; body: unknown };

/** A GitHub that answers by "METHOD path" and records every call. */
export function fakeGitHub(routes: Record<string, Reply | ((call: Call) => Reply | Promise<Reply>)>) {
  const calls: Call[] = [];
  const impl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const auth = new Headers(init?.headers).get('authorization');
    const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    const call = { method: init?.method ?? 'GET', path: url.pathname, auth: auth?.replace(/^Bearer /, '') ?? null, body };
    calls.push(call);
    const route = routes[`${call.method} ${call.path}`];
    if (!route) return Response.json({ message: 'Not Found' }, { status: 404 });
    const reply = await (typeof route === 'function' ? route(call) : route);
    return Response.json(reply.body, { status: reply.status ?? 200 });
  }) as typeof fetch;
  return { impl, calls };
}

export const tokenReply = (token: string, expiresAt: number): Reply => ({
  status: 201,
  body: { token, expires_at: new Date(expiresAt).toISOString() },
});

/**
 * A minimal app built on @astropods/github-appsdk, for trying the SDK without
 * an agent around it.
 *
 *   /            status, and links to everything below
 *   /status      the app's status as JSON, with the permissions it has and lacks
 *   /github-app  the SDK's setup page: create the app, then install it
 *   /repos       repositories the installation can see, with an installation token
 *   /token       the installation token's expiry and a fingerprint (never the token)
 *   /signin      sign in to GitHub as yourself, through the app
 *   /me          who GitHub says you are, asked with your own token
 *   /signout     forget and revoke your sign-in (POST, from the button on /)
 *
 * The server listens on 127.0.0.1 only, and answers only requests whose Host is
 * localhost or 127.0.0.1 on its port, so the setup page is open to this machine
 * and nobody else: a site that rebinds its own hostname to 127.0.0.1 can't read
 * or drive it. Secrets are kept in .data/secrets.json,
 * encrypted with GITHUB_APP_STORE_KEY.
 */

import { createHash } from 'node:crypto';
import {
  NotReadyError,
  type OwnerType,
  SignInRequiredError,
  createGitHubApp,
  encryptedFileStore,
} from '@astropods/github-appsdk';

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_URL = `http://localhost:${PORT}`;
/** This app has one person, you. A chat agent would use the chat user's id. */
const ME = 'local';

function fatal(message: string): never {
  console.error(message);
  process.exit(1);
}

const owner = process.env.GITHUB_OWNER?.trim() || fatal('Set GITHUB_OWNER (see .env.example).');
const ownerType: OwnerType = process.env.GITHUB_OWNER_TYPE === 'organization' ? 'organization' : 'user';
const storeKey =
  process.env.GITHUB_APP_STORE_KEY?.trim() ||
  fatal('Set GITHUB_APP_STORE_KEY: generate one with `bun run keygen` and put it in .env.');

const appId = process.env.GITHUB_APP_ID?.trim();
const privateKey = process.env.GITHUB_APP_PRIVATE_KEY;
if (appId && !privateKey) fatal('GITHUB_APP_ID is set but GITHUB_APP_PRIVATE_KEY is not: set both, or neither.');

const app = createGitHubApp({
  owner,
  ownerType,
  credentials:
    appId && privateKey
      ? {
          appId,
          privateKey,
          installationId: Number(process.env.GITHUB_APP_INSTALLATION_ID) || undefined,
          clientId: process.env.GITHUB_APP_CLIENT_ID,
          clientSecret: process.env.GITHUB_APP_CLIENT_SECRET,
        }
      : undefined,
  manifest: {
    name: process.env.GITHUB_APP_NAME || `appsdk-starter-${owner}`,
    description: 'Local test app for @astropods/github-appsdk.',
    permissions: { issues: 'read' },
  },
  store: encryptedFileStore({ file: process.env.GITHUB_APP_STATE_FILE || '.data/secrets.json', key: storeKey }),
  publicUrl: PUBLIC_URL,
  // NOT SAFE TO COPY. Everyone may set up this app only because the server
  // below listens on loopback and refuses any Host but its own. A deployed app
  // must check who is asking here, against a verified identity.
  authorize: () => true,
  userSignIn: true,
  onUserSignIn: (key, user) => console.log(`  ${key} signed in as @${user.login}`),
});

const fingerprint = (token: string) => createHash('sha256').update(token).digest('hex').slice(0, 12);

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c);

const html = (body: string) =>
  new Response(
    `<!doctype html><meta charset="utf-8"><title>appsdk starter</title>
<style>body{font:15px/1.5 system-ui;max-width:42rem;margin:2rem auto;padding:0 1rem}code,pre{background:#f3f3f3;padding:.1rem .3rem;border-radius:4px}pre{padding:.6rem;overflow:auto}</style>
${body}`,
    { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } },
  );

function failure(err: unknown): Response {
  if (err instanceof NotReadyError) {
    return Response.json({ error: err.message, setup: `${PUBLIC_URL}/github-app` }, { status: 503 });
  }
  if (err instanceof SignInRequiredError) {
    return Response.json({ error: err.message, signIn: `${PUBLIC_URL}/signin` }, { status: 401 });
  }
  return Response.json({ error: err instanceof Error ? err.message : String(err) }, { status: 502 });
}

const gh = (token: string, path: string, init: RequestInit = {}) =>
  fetch(`https://api.github.com${path}`, {
    ...init,
    headers: {
      authorization: `Bearer ${token}`,
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      ...init.headers,
    },
  });

/** The only Host values this server answers to. Anything else is DNS rebinding or a mistake. */
const OWN_HOSTS = new Set([`localhost:${PORT}`, `127.0.0.1:${PORT}`]);

Bun.serve({
  hostname: '127.0.0.1',
  port: PORT,
  async fetch(req) {
    if (!OWN_HOSTS.has(req.headers.get('host') ?? '')) {
      return new Response('This server answers only on localhost.', { status: 421 });
    }
    const setup = await app.handle(req);
    if (setup) return setup;

    const { pathname } = new URL(req.url);
    try {
      switch (pathname) {
        case '/': {
          const s = await app.status();
          const me = s.source === 'none' ? null : await app.users.get(ME).catch(() => null);
          return html(`<h1>appsdk starter</h1>
<p>Owner: <code>${esc(owner)}</code> (${ownerType})</p>
<pre>${esc(JSON.stringify(s, null, 2))}</pre>
<p>Signed in: ${me ? `<code>@${esc(me.login)}</code>` : 'no'}</p>
<ul>
  <li><a href="/github-app">Setup page</a>${s.ready ? '' : ' (start here)'}</li>
  <li><a href="/status">Status and permissions</a></li>
  <li><a href="/repos">Repositories the installation can see</a></li>
  <li><a href="/token">Installation token expiry and fingerprint</a></li>
  <li><a href="/signin">Sign in to GitHub as yourself</a></li>
  <li><a href="/me">Who you signed in as</a></li>
</ul>
<form method="post" action="/signout"><button type="submit">Sign out</button></form>`);
        }

        case '/status':
          return Response.json(await app.status());

        case '/repos': {
          const res = await gh(await app.token(), '/installation/repositories?per_page=100');
          if (!res.ok) return Response.json({ error: `GitHub answered ${res.status}` }, { status: 502 });
          const body = (await res.json()) as { total_count: number; repositories: { full_name: string }[] };
          return Response.json({ total: body.total_count, repositories: body.repositories.map((r) => r.full_name) });
        }

        case '/token': {
          const t = await app.installationToken();
          return Response.json({ fingerprint: fingerprint(t.token), expiresAt: new Date(t.expiresAt).toISOString() });
        }

        case '/signin':
          return Response.redirect(await app.users.signInUrl(ME, { label: 'the starter on this machine' }), 303);

        case '/me': {
          const token = await app.users.token(ME);
          const res = await gh(token, '/user');
          if (!res.ok) return Response.json({ error: `GitHub answered ${res.status}` }, { status: 502 });
          const you = (await res.json()) as { login: string; id: number; name: string | null };
          const me = await app.users.get(ME);
          return Response.json({
            login: you.login,
            id: you.id,
            name: you.name,
            expiresAt: me?.expiresAt ? new Date(me.expiresAt).toISOString() : null,
            fingerprint: fingerprint(token),
          });
        }

        case '/signout': {
          // A POST from this server's own page only, so another site can't sign you out.
          if (req.method !== 'POST' || req.headers.get('origin') !== PUBLIC_URL) {
            return new Response('Sign out from the button on the home page.', { status: 405 });
          }
          const out = await app.users.signOut(ME);
          if (!out.revoked) console.warn(`  sign-out could not revoke the token on GitHub: ${out.error}`);
          return Response.redirect('/', 303);
        }
      }
    } catch (err) {
      return failure(err);
    }
    return new Response('not found', { status: 404 });
  },
});

const s = await app.status();
console.log(`appsdk starter on ${PUBLIC_URL} for ${ownerType} ${owner}`);
console.log(
  s.ready
    ? `  app ${s.slug ?? s.appId} (${s.source}) is installed, installation ${s.installationId}`
    : `  not ready: open ${PUBLIC_URL}/github-app${s.error ? ` (${s.error})` : ''}`,
);

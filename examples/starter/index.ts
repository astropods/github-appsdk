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
 *   /me          who you signed in as, and your token's fingerprint
 *   /upload      upload a file to GitHub's user-attachments as you
 *   /signout     forget and revoke your sign-in
 *
 * The server listens on 127.0.0.1 only, so the setup page is open to anyone on
 * this machine and nobody else. Secrets are kept in .data/secrets.json,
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
    // Issues write, as foreman has: the upload test attaches a file as an issue would.
    permissions: { issues: 'write' },
  },
  store: encryptedFileStore({ file: process.env.GITHUB_APP_STATE_FILE || '.data/secrets.json', key: storeKey }),
  publicUrl: PUBLIC_URL,
  // Safe only because the server is bound to loopback below. A deployed app
  // must check who is asking here.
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

/** The same upload foreman makes for an issue attachment, here with your sign-in. */
async function upload(file: File, repo: string): Promise<Response> {
  const token = await app.users.token(ME);
  const repoRes = await gh(token, `/repos/${repo}`);
  if (!repoRes.ok) {
    return Response.json({ error: `reading ${repo} as you: GitHub answered ${repoRes.status}` }, { status: 502 });
  }
  const { id } = (await repoRes.json()) as { id: number };
  const url = new URL('https://uploads.github.com/user-attachments/assets');
  url.searchParams.set('name', file.name || 'upload.bin');
  url.searchParams.set('content_type', file.type || 'application/octet-stream');
  url.searchParams.set('repository_id', String(id));
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      accept: 'application/json',
      'content-type': file.type || 'application/octet-stream',
    },
    body: new Uint8Array(await file.arrayBuffer()),
  });
  const text = await res.text();
  return Response.json(
    { uploaded: res.ok, status: res.status, response: text.slice(0, 1000) },
    { status: res.ok ? 200 : 502 },
  );
}

Bun.serve({
  hostname: '127.0.0.1',
  port: PORT,
  async fetch(req) {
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
  <li><a href="/upload">Upload a file as you</a></li>
  <li><a href="/signout">Sign out</a></li>
</ul>`);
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
          return Response.redirect(await app.users.signInUrl(ME), 303);

        case '/me': {
          const me = await app.users.get(ME);
          if (!me) throw new SignInRequiredError(ME);
          const token = await app.users.token(ME);
          return Response.json({
            login: me.login,
            id: me.id,
            expiresAt: me.expiresAt ? new Date(me.expiresAt).toISOString() : null,
            fingerprint: fingerprint(token),
          });
        }

        case '/upload': {
          if (req.method === 'POST') {
            const form = await req.formData();
            const file = form.get('file');
            const repo = String(form.get('repo') ?? '').trim();
            if (!(file instanceof File) || !repo) {
              return Response.json({ error: 'pick a file and a repository' }, { status: 400 });
            }
            return await upload(file, repo);
          }
          return html(`<h1>Upload as you</h1>
<p>Uploads to GitHub's user-attachments store with your sign-in token, the way foreman attaches a screenshot to an issue. Nothing is posted to an issue.</p>
<form method="post" enctype="multipart/form-data">
  <p><label>Repository <input name="repo" value="${esc(process.env.GITHUB_REPO ?? '')}" placeholder="owner/name" required></label></p>
  <p><input type="file" name="file" required></p>
  <p><button type="submit">Upload</button></p>
</form>`);
        }

        case '/signout':
          await app.users.signOut(ME);
          return Response.redirect('/', 303);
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

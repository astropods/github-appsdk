import { describe, expect, spyOn, test } from 'bun:test';
import {
  type GitHubAppOptions,
  MANIFEST_FIELD,
  NotReadyError,
  createGitHubApp,
  escapeHtml,
  memorySecretStore,
} from '../src';
import { type StoredState, stateStore } from '../src/store';
import { signState } from '../src/state';
import { fakeGitHub, keys, tokenReply } from './helpers';

const HOUR = 60 * 60 * 1000;
const T0 = 1_800_000_000_000;
const PUBLIC = 'https://foreman.example';

const manifest = { name: 'foreman', permissions: { issues: 'write', members: 'read' } } as const;

function setup(
  routes: Parameters<typeof fakeGitHub>[0],
  over: Partial<GitHubAppOptions> = {},
) {
  const gh = fakeGitHub(routes);
  let now = T0;
  const secrets = over.store ?? memorySecretStore();
  const app = createGitHubApp({
    owner: 'astropods',
    publicUrl: PUBLIC,
    authorize: () => true,
    fetch: gh.impl,
    now: () => now,
    ...over,
    store: secrets,
  });
  return { app, gh, secrets, store: stateStore(secrets), tick: (ms: number) => (now += ms) };
}

/** A secret store already holding this app state. */
const withState = (state: StoredState) => memorySecretStore({ 'github-app': JSON.stringify(state) });

const provided = { clientId: 'Iv23liFOREMAN', privateKey: keys.privateKey };
const req = (path: string, init: RequestInit = {}) => new Request(`${PUBLIC}${path}`, init);

describe('tokens from a provided app', () => {
  test('finds the installation on the owner, mints a token, and remembers the installation', async () => {
    const { app, gh, store } = setup(
      {
        'GET /orgs/astropods/installation': { body: { id: 9, account: { login: 'astropods' } } },
        'POST /app/installations/9/access_tokens': tokenReply('ghs_one', T0 + HOUR),
      },
      { credentials: provided },
    );

    expect(await app.token()).toBe('ghs_one');
    expect((await store.load()).installationId).toBe(9);
    expect(gh.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'GET /orgs/astropods/installation',
      'POST /app/installations/9/access_tokens',
    ]);
    // Both calls are signed as the app, never with an installation token.
    expect(gh.calls.every((c) => c.auth?.split('.').length === 3)).toBe(true);
  });

  test('falls back to a user installation when the owner is not an organization', async () => {
    const { app } = setup(
      {
        'GET /users/astropods/installation': { body: { id: 3, account: { login: 'astropods' } } },
        'POST /app/installations/3/access_tokens': tokenReply('ghs_user', T0 + HOUR),
      },
      { credentials: provided },
    );

    expect(await app.token()).toBe('ghs_user');
  });

  test("signs the app's JWT with its client ID, as GitHub recommends", async () => {
    const { app, gh } = setup(
      {
        'GET /orgs/astropods/installation': { body: { id: 9, account: { login: 'astropods' } } },
        'POST /app/installations/9/access_tokens': tokenReply('ghs_one', T0 + HOUR),
      },
      { credentials: provided },
    );
    await app.token();
    const payload = JSON.parse(Buffer.from(gh.calls[0]?.auth?.split('.')[1] ?? '', 'base64url').toString('utf8'));
    expect(payload.iss).toBe('Iv23liFOREMAN');
  });

  test('looks the installation up once, then reuses it', async () => {
    const { app, gh } = setup(
      {
        'GET /orgs/astropods/installation': { body: { id: 5, account: { login: 'astropods' } } },
        'POST /app/installations/5/access_tokens': tokenReply('ghs_five', T0 + 60_000),
      },
      { credentials: provided },
    );

    await app.token();
    await app.token();
    expect(gh.calls.filter((c) => c.path === '/orgs/astropods/installation')).toHaveLength(1);
  });

  test('reuses a token until five minutes before it expires', async () => {
    let n = 0;
    const { app, gh, tick } = setup(
      {
        'GET /orgs/astropods/installation': { body: { id: 9 } },
        'POST /app/installations/9/access_tokens': () => tokenReply(`ghs_${++n}`, T0 + HOUR * n),
      },
      { credentials: provided },
    );

    expect(await app.token()).toBe('ghs_1');
    tick(HOUR - 6 * 60 * 1000);
    expect(await app.token()).toBe('ghs_1');
    tick(2 * 60 * 1000);
    expect(await app.token()).toBe('ghs_2');
    expect(gh.calls.filter((c) => c.method === 'POST')).toHaveLength(2);
  });

  test('mints once for callers that ask at the same time', async () => {
    const { app, gh } = setup(
      {
        'GET /orgs/astropods/installation': { body: { id: 9 } },
        'POST /app/installations/9/access_tokens': tokenReply('ghs_one', T0 + HOUR),
      },
      { credentials: provided },
    );

    const tokens = await Promise.all([app.token(), app.token(), app.token()]);
    expect(tokens).toEqual(['ghs_one', 'ghs_one', 'ghs_one']);
    expect(gh.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
  });

  test('says how to install the app when it is not installed', async () => {
    const { app } = setup({}, { credentials: provided });

    await expect(app.token()).rejects.toBeInstanceOf(NotReadyError);
    await expect(app.token()).rejects.toThrow('not installed on astropods');
  });

  test('forgets a remembered installation GitHub no longer has, so the next call looks again', async () => {
    const { app, store } = setup(
      { 'POST /app/installations/9/access_tokens': { status: 404, body: { message: 'Not Found' } } },
      { credentials: provided, store: withState({ installationId: 9 }) },
    );

    await expect(app.token()).rejects.toThrow('HTTP 404');
    expect((await store.load()).installationId).toBeUndefined();
  });

  test('refuses a mangled private key when created, not on first use', () => {
    expect(() =>
      createGitHubApp({ owner: 'a', publicUrl: PUBLIC, authorize: () => true, credentials: { clientId: 'Iv1', privateKey: 'nope' } }),
    ).toThrow('not a PEM private key');
  });

  test('needs credentials or a manifest', () => {
    expect(() => createGitHubApp({ owner: 'a', publicUrl: PUBLIC, authorize: () => true })).toThrow(
      'either credentials or a manifest',
    );
  });
});

describe('repository-scoped tokens', () => {
  const routes = (mint: (call: { body: Record<string, unknown> | null }) => ReturnType<typeof tokenReply>) => ({
    'GET /orgs/astropods/installation': { body: { id: 9, account: { login: 'astropods' } } },
    'POST /app/installations/9/access_tokens': mint,
  });

  test('asks GitHub for a token limited to the named repositories', async () => {
    const { app, gh } = setup(routes(() => tokenReply('ghs_scoped', T0 + HOUR)), { credentials: provided });
    expect(await app.token({ repositories: ['foreman'] })).toBe('ghs_scoped');
    const mint = gh.calls.find((c) => c.path === '/app/installations/9/access_tokens');
    expect(mint?.body).toEqual({ repositories: ['foreman'] });
  });

  test('an unscoped token sends no body, as before', async () => {
    const { app, gh } = setup(routes(() => tokenReply('ghs_all', T0 + HOUR)), { credentials: provided });
    await app.token();
    expect(gh.calls.find((c) => c.path === '/app/installations/9/access_tokens')?.body).toBeNull();
  });

  test('caches each scope on its own, so a scoped token is never handed out for another scope', async () => {
    const { app, gh } = setup(
      routes((call) => tokenReply(`ghs_${(call.body?.repositories as string[] | undefined)?.join('+') ?? 'all'}`, T0 + HOUR)),
      { credentials: provided },
    );
    expect(await app.token({ repositories: ['foreman'] })).toBe('ghs_foreman');
    expect(await app.token({ repositories: ['other'] })).toBe('ghs_other');
    expect(await app.token()).toBe('ghs_all');
    expect(await app.token({ repositories: ['Foreman'] }), 'repository names match without regard to case').toBe('ghs_foreman');
    expect(gh.calls.filter((c) => c.path === '/app/installations/9/access_tokens')).toHaveLength(3);
  });

  const mintCalls = (gh: { calls: { path: string; body: Record<string, unknown> | null }[] }) =>
    gh.calls.filter((c) => c.path === '/app/installations/9/access_tokens');

  test('an empty list is an error, never a token for the whole installation', async () => {
    const { app, gh } = setup(routes(() => tokenReply('ghs_all', T0 + HOUR)), { credentials: provided });
    await expect(app.token({ repositories: [] })).rejects.toThrow('repositories is empty');
    expect(mintCalls(gh)).toHaveLength(0);
  });

  test('a scoped mint that failed is tried again on the next call', async () => {
    let n = 0;
    const { app, gh } = setup(
      routes(() => (++n === 1 ? { status: 500, body: { message: 'boom' } } : tokenReply('ghs_retry', T0 + HOUR))),
      { credentials: provided },
    );
    await expect(app.token({ repositories: ['foreman'] })).rejects.toThrow('HTTP 500');
    expect(await app.token({ repositories: ['foreman'] })).toBe('ghs_retry');
    expect(mintCalls(gh)).toHaveLength(2);
  });

  test('concurrent callers of one scope share a single mint', async () => {
    const { app, gh } = setup(routes(() => tokenReply('ghs_shared', T0 + HOUR)), { credentials: provided });
    const tokens = await Promise.all([1, 2, 3].map(() => app.token({ repositories: ['foreman'] })));
    expect(tokens).toEqual(['ghs_shared', 'ghs_shared', 'ghs_shared']);
    expect(mintCalls(gh)).toHaveLength(1);
  });

  test('names that differ only in case send one repository', async () => {
    const { app, gh } = setup(routes(() => tokenReply('ghs_one', T0 + HOUR)), { credentials: provided });
    await app.token({ repositories: ['a', 'A'] });
    expect((mintCalls(gh)[0]?.body?.repositories as string[]).length).toBe(1);
  });

  const createdApp = () => withState({ app: { appId: '1', slug: 's', privateKey: keys.privateKey }, installationId: 9 });

  test('a new installation drops cached scoped tokens, so the next call mints again', async () => {
    let n = 0;
    const { app, gh } = setup(
      {
        'GET /app/installations/9': { body: { id: 9, account: { login: 'astropods' } } },
        'POST /app/installations/9/access_tokens': () => tokenReply(`ghs_${++n}`, T0 + HOUR),
      },
      { manifest, store: createdApp() },
    );
    expect(await app.token({ repositories: ['foreman'] })).toBe('ghs_1');
    expect((await app.handle(req('/github-app/installed?installation_id=9')))?.status).toBe(303);
    expect(await app.token({ repositories: ['foreman'] })).toBe('ghs_2');
    expect(mintCalls(gh)).toHaveLength(2);
  });

  test('a scoped mint still in flight when the installation changes does not refill the cache', async () => {
    let n = 0;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const { app, gh } = setup(
      {
        'GET /app/installations/9': { body: { id: 9, account: { login: 'astropods' } } },
        'POST /app/installations/9/access_tokens': async () => {
          const mine = ++n;
          if (mine === 1) await gate;
          return tokenReply(`ghs_${mine}`, T0 + HOUR);
        },
      },
      { manifest, store: createdApp() },
    );
    const pending = app.token({ repositories: ['foreman'] });
    while (mintCalls(gh).length === 0) await new Promise((r) => setTimeout(r, 1));
    expect((await app.handle(req('/github-app/installed?installation_id=9')))?.status).toBe(303);
    release();
    expect(await pending, 'the caller that started it still gets its answer').toBe('ghs_1');
    expect(await app.token({ repositories: ['foreman'] }), 'the token from before the change is not reused').toBe('ghs_2');
  });

  test('refuses an owner/name or anything else that is not a repository name', async () => {
    const { app } = setup(routes(() => tokenReply('ghs', T0 + HOUR)), { credentials: provided });
    await expect(app.token({ repositories: ['astropods/foreman'] })).rejects.toThrow('without its owner');
    await expect(app.token({ repositories: ['../x'] })).rejects.toThrow('not a repository name');
  });
});

describe('status', () => {
  test('reports no app before one is created', async () => {
    const { app } = setup({}, { manifest });

    expect(await app.status()).toEqual({ source: 'none', ready: false });
  });

  test('reports a provided app that is not installed, with its install link', async () => {
    const { app } = setup({ 'GET /app': { body: { id: 42, slug: 'foreman-bot' } } }, { credentials: provided });

    expect(await app.status()).toEqual({
      source: 'provided',
      appId: '42',
      slug: 'foreman-bot',
      installUrl: 'https://github.com/apps/foreman-bot/installations/new',
      ready: false,
    });
  });

  test('reports a ready app with its installation', async () => {
    const { app } = setup(
      {
        'GET /app': { body: { id: 42, slug: 'foreman-bot' } },
        'GET /orgs/astropods/installation': { body: { id: 9 } },
        'GET /app/installations/9': { body: { id: 9, account: { login: 'astropods' } } },
      },
      { credentials: provided },
    );

    const s = await app.status();
    expect(s).toMatchObject({ source: 'provided', ready: true, installationId: 9 });
    expect(s.error).toBeUndefined();
  });

  test('an uninstalled app is not ready, and its remembered installation is forgotten', async () => {
    const { app, store } = setup(
      {
        'GET /app': { body: { id: 42, slug: 'foreman-bot' } },
        'GET /app/installations/9': { status: 404, body: { message: 'Not Found' } },
      },
      { credentials: provided, store: withState({ installationId: 9 }) },
    );

    const s = await app.status();
    expect(s.ready).toBe(false);
    expect(s.installationId).toBeUndefined();
    expect(s.error).toContain('no longer installed');
    expect((await store.load()).installationId).toBeUndefined();
  });

  test('is not ready when GitHub cannot confirm the installation', async () => {
    const { app, store } = setup(
      {
        'GET /app': { body: { id: 42, slug: 'foreman-bot' } },
        'GET /app/installations/9': { status: 503, body: { message: 'unavailable' } },
      },
      { credentials: provided, store: withState({ installationId: 9 }) },
    );

    const s = await app.status();
    expect(s).toMatchObject({ ready: false, error: expect.stringContaining('HTTP 503') });
    // An outage is not an uninstall: the installation is kept.
    expect((await store.load()).installationId).toBe(9);
  });

  test("reports the installation's permissions, and what the manifest asks for that it lacks", async () => {
    const { app } = setup(
      {
        'GET /app': {
          body: { id: 42, slug: 'foreman-bot', permissions: { issues: 'write', members: 'read', metadata: 'read' } },
        },
        'GET /orgs/astropods/installation': { body: { id: 9 } },
        // The owner has not accepted the app's newer Issues write yet.
        'GET /app/installations/9': {
          body: { id: 9, account: { login: 'astropods' }, permissions: { issues: 'read', metadata: 'read' } },
        },
      },
      { credentials: provided, manifest },
    );

    const s = await app.status();
    expect(s.error).toBeUndefined();
    expect(s.permissions).toEqual({
      granted: { issues: 'read', metadata: 'read' },
      requested: { issues: 'write', members: 'read', metadata: 'read' },
      missing: { issues: 'write', members: 'read' },
    });
  });

  test('missingPermissions ranks admin over write over read', async () => {
    const { missingPermissions } = await import('../src');
    expect(missingPermissions({ a: 'read', b: 'write', c: 'write' }, { a: 'write', b: 'admin', c: 'read' })).toEqual({
      c: 'write',
    });
    expect(missingPermissions({ a: 'read' }, {})).toEqual({ a: 'read' });
  });

  test('reports why it could not read GitHub, without throwing', async () => {
    const { app } = setup({ 'GET /app': { status: 500, body: { message: 'boom' } } }, { credentials: provided });

    expect(await app.status()).toMatchObject({ source: 'provided', ready: false, error: expect.stringContaining('HTTP 500') });
  });
});

describe('the setup flow', () => {
  const conversion = {
    status: 201,
    body: { id: 77, slug: 'foreman-astropods', pem: keys.privateKey, client_id: 'Iv1', client_secret: 'cs', webhook_secret: null, html_url: 'https://github.com/apps/foreman-astropods', owner: { login: 'astropods' } },
  };

  /** Starts setup as a browser would, returning the state GitHub carries and the cookie it set. */
  async function startSetup(app: ReturnType<typeof setup>['app']) {
    const res = await app.handle(req('/github-app/create', { method: 'POST' }));
    const state = decodeURIComponent(/state=([^"&]+)/.exec((await res?.text()) ?? '')?.[1] ?? '');
    const cookie = /github_app_setup=([^;]+)/.exec(res?.headers.get('set-cookie') ?? '')?.[1] ?? '';
    return { state, cookie };
  }
  const callbackAs = (state: string, cookie: string, code = 'abc') =>
    req(`/github-app/callback?code=${code}&state=${encodeURIComponent(state)}`, {
      headers: { cookie: `github_app_setup=${cookie}` },
    });

  test('ignores paths outside the base path', async () => {
    const { app } = setup({}, { manifest });

    expect(await app.handle(req('/other'))).toBeNull();
    expect(await app.handle(req('/github-appx'))).toBeNull();
  });

  test('refuses everyone the authorize check rejects', async () => {
    const { app } = setup({}, { manifest, authorize: () => false });

    for (const r of [req('/github-app'), req('/github-app/create', { method: 'POST' }), req('/github-app/callback?code=x')]) {
      expect((await app.handle(r))?.status).toBe(403);
    }
  });

  test('offers to create the app when there is none', async () => {
    const { app } = setup({}, { manifest });
    const res = await app.handle(req('/github-app'));

    expect(res?.status).toBe(200);
    const body = await res?.text();
    expect(body).toContain('action="/github-app/create"');
    expect(body).toContain('<code>astropods</code>');
  });

  test('posts the manifest to the organization with a signed state', async () => {
    const { app } = setup({}, { manifest });
    const body = await (await app.handle(req('/github-app/create', { method: 'POST' })))?.text();

    expect(body).toContain('action="https://github.com/organizations/astropods/settings/apps/new?state=');
    const manifestJson = /name="manifest" value="([^"]+)"/.exec(body ?? '')?.[1].replace(/&#34;/g, '"');
    expect(JSON.parse(manifestJson ?? '{}')).toMatchObject({
      name: 'foreman',
      redirect_url: `${PUBLIC}/github-app/callback`,
      setup_url: `${PUBLIC}/github-app/installed`,
      default_permissions: { metadata: 'read', issues: 'write', members: 'read' },
    });
  });

  test('refuses to start from another site', async () => {
    const { app } = setup({}, { manifest });

    const crossSite = req('/github-app/create', { method: 'POST', headers: { 'sec-fetch-site': 'cross-site' } });
    expect((await app.handle(crossSite))?.status).toBe(403);
    const otherOrigin = req('/github-app/create', { method: 'POST', headers: { origin: 'https://evil.example' } });
    expect((await app.handle(otherOrigin))?.status).toBe(403);
    const sameOrigin = req('/github-app/create', { method: 'POST', headers: { origin: PUBLIC, 'sec-fetch-site': 'same-origin' } });
    expect((await app.handle(sameOrigin))?.status).toBe(200);
  });

  test("the setup page's referrer policy lets a browser send its real Origin on the create POST", async () => {
    // Under no-referrer a browser sends `Origin: null`, which the check refuses.
    const { app } = setup({}, { manifest });
    const res = await app.handle(req('/github-app'));
    expect(res?.headers.get('referrer-policy')).toBe('same-origin');
    const nullOrigin = req('/github-app/create', { method: 'POST', headers: { origin: 'null' } });
    expect((await app.handle(nullOrigin))?.status).toBe(403);
  });

  test('stores the created app, then sends the browser to install it', async () => {
    const { app, store } = setup({ 'POST /app-manifests/abc/conversions': conversion }, { manifest });
    const { state, cookie } = await startSetup(app);
    expect(cookie).not.toBe('');

    const res = await app.handle(callbackAs(state, cookie));

    expect(res?.status).toBe(303);
    expect(res?.headers.get('location')).toBe('https://github.com/apps/foreman-astropods/installations/new');
    const saved = await store.load();
    expect(saved.app).toMatchObject({ appId: '77', slug: 'foreman-astropods', clientId: 'Iv1' });
    // The state that brought the callback is spent.
    const again = await app.handle(callbackAs(state, cookie));
    expect(again?.status).toBe(400);
  });

  test('sets the setup cookie HttpOnly and SameSite=Lax, and Secure on https', async () => {
    const { app } = setup({}, { manifest });
    const res = await app.handle(req('/github-app/create', { method: 'POST' }));
    const set = res?.headers.get('set-cookie') ?? '';
    expect(set).toContain('HttpOnly');
    expect(set).toContain('SameSite=Lax');
    expect(set).toContain('Secure');
    expect(set).toContain('Path=/github-app');
  });

  test('a setup link works only in the browser that started it', async () => {
    const { app, gh, store } = setup({ 'POST /app-manifests/abc/conversions': conversion }, { manifest });
    const { state } = await startSetup(app);

    const elsewhere = await app.handle(callbackAs(state, 'another-browser'));
    expect(elsewhere?.status).toBe(400);
    expect(await elsewhere?.text()).toContain('browser that started it');
    expect(gh.calls).toHaveLength(0);
    expect((await store.load()).app).toBeUndefined();
  });

  test("refuses an app that isn't owned by the configured owner, and stores nothing", async () => {
    const theirs = { ...conversion, body: { ...conversion.body, slug: 'mallory-app', owner: { login: 'mallory' } } };
    const { app, store } = setup({ 'POST /app-manifests/abc/conversions': theirs }, { manifest });
    const { state, cookie } = await startSetup(app);

    const res = await app.handle(callbackAs(state, cookie));
    expect(res?.status).toBe(400);
    expect(await res?.text()).toContain('belongs to mallory');
    expect((await store.load()).app).toBeUndefined();
  });

  test('a failed conversion spends the state', async () => {
    const { app } = setup({ 'POST /app-manifests/abc/conversions': { status: 422, body: { message: 'expired' } } }, { manifest });
    const { state, cookie } = await startSetup(app);
    expect((await app.handle(callbackAs(state, cookie)))?.status).toBe(502);
    const again = await app.handle(callbackAs(state, cookie));
    expect(again?.status).toBe(400);
    expect(await again?.text()).toContain('already used');
  });

  test('two setups finishing at once keep the first app', async () => {
    const second = { ...conversion, body: { ...conversion.body, id: 78, slug: 'foreman-astropods-2' } };
    const { app, store } = setup(
      { 'POST /app-manifests/abc/conversions': conversion, 'POST /app-manifests/def/conversions': second },
      { manifest },
    );
    const one = await startSetup(app);
    const two = await startSetup(app);
    const [a, b] = await Promise.all([app.handle(callbackAs(one.state, one.cookie)), app.handle(callbackAs(two.state, two.cookie, 'def'))]);
    const statuses = [a?.status, b?.status].sort();
    expect(statuses).toEqual([303, 409]);
    expect((await store.load()).app?.appId).toBe('77');
  });

  test('rejects a callback with a forged or missing state', async () => {
    const { app, gh } = setup({ 'POST /app-manifests/abc/conversions': conversion }, { manifest });
    await app.handle(req('/github-app/create', { method: 'POST' }));

    const forged = signState('not-the-secret', T0);
    expect((await app.handle(req(`/github-app/callback?code=abc&state=${forged}`)))?.status).toBe(400);
    expect((await app.handle(req('/github-app/callback?code=abc')))?.status).toBe(400);
    expect(gh.calls).toHaveLength(0);
  });

  test('will not create a second app over the first', async () => {
    const { app } = setup({}, { manifest, store: withState({ app: { appId: '1', slug: 's', privateKey: keys.privateKey } }) });

    expect((await app.handle(req('/github-app/create', { method: 'POST' })))?.status).toBe(409);
  });

  test('never offers creation for a provided app', async () => {
    const { app } = setup({}, { credentials: provided, manifest });

    expect((await app.handle(req('/github-app/create', { method: 'POST' })))?.status).toBe(404);
    expect((await app.handle(req('/github-app/callback?code=x&state=y')))?.status).toBe(404);
  });

  test('keeps an installation on the owner, after checking it belongs to the app', async () => {
    const { app, store } = setup(
      {
        'GET /app/installations/11': { body: { id: 11, account: { login: 'Astropods' } } },
        'POST /app/installations/11/access_tokens': tokenReply('ghs_new', T0 + HOUR),
      },
      { manifest, store: withState({ app: { appId: '1', slug: 's', privateKey: keys.privateKey } }) },
    );

    const res = await app.handle(req('/github-app/installed?installation_id=11&setup_action=install'));

    expect(res?.status).toBe(303);
    expect(res?.headers.get('location')).toBe(`${PUBLIC}/github-app`);
    expect((await store.load()).installationId).toBe(11);
    expect(await app.token()).toBe('ghs_new');
  });

  test('refuses an installation on another account', async () => {
    const { app, store } = setup(
      { 'GET /app/installations/11': { body: { id: 11, account: { login: 'someone-else' } } } },
      { manifest, store: withState({ app: { appId: '1', slug: 's', privateKey: keys.privateKey } }) },
    );

    const res = await app.handle(req('/github-app/installed?installation_id=11'));

    expect(res?.status).toBe(400);
    expect(await res?.text()).toContain('someone-else');
    expect((await store.load()).installationId).toBeUndefined();
  });

  test('escapes what it writes into a page', async () => {
    const { app } = setup({}, { manifest, owner: '<script>x</script>' });
    const body = await (await app.handle(req('/github-app')))?.text();

    expect(body).not.toContain('<script>x</script>');
    expect(body).toContain('&#60;script&#62;');
  });
});

describe('publicUrl', () => {
  test('is a configured http(s) URL, never a function of the request', () => {
    const fromHost = ((req: Request) => new URL(req.url).origin) as unknown as string;
    expect(() => setup({}, { manifest, publicUrl: fromHost })).toThrow(/string from configuration/);
    expect(() => setup({}, { manifest, publicUrl: 'not a url' })).toThrow(/not a URL/);
    expect(() => setup({}, { manifest, publicUrl: 'ftp://x.example' })).toThrow(/http or https/);
    expect(() => setup({}, { manifest, publicUrl: 'https://x.example/?a=1' })).toThrow(/query or fragment/);
  });

  test('a forged Host changes nothing GitHub is sent', async () => {
    const { app } = setup({}, { manifest });
    const forged = new Request('https://evil.example/github-app/create', {
      method: 'POST',
      headers: { origin: 'https://evil.example' },
    });
    // The create is refused (its Origin isn't the agent's), and the page never names evil.example.
    expect((await app.handle(forged))?.status).toBe(403);
    const page = await app.handle(new Request('https://evil.example/github-app'));
    expect(await page?.text()).not.toContain('evil.example');
    const real = await app.handle(req('/github-app/create', { method: 'POST', headers: { origin: PUBLIC } }));
    expect(real?.status).toBe(200);
    // The manifest's redirect is built on the configured URL. Values are HTML-escaped in the page.
    const html = (await real?.text()) ?? '';
    const manifestJson = /name="manifest" value="([^"]+)"/.exec(html)?.[1]?.replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c)));
    expect(JSON.parse(manifestJson ?? '{}').redirect_url).toBe(`${PUBLIC}/github-app/callback`);
  });
});

describe('basePath', () => {
  test('must be a path that names something, not / or a relative path', () => {
    expect(() => setup({}, { manifest, basePath: '/' })).toThrow(/must be a path/);
    expect(() => setup({}, { manifest, basePath: 'github-app' })).toThrow(/must be a path/);
    expect(() => setup({}, { manifest, basePath: '/a b' })).toThrow(/must be a path/);
  });

  test('a nested base path works, with or without a trailing slash', async () => {
    const { app } = setup({}, { manifest, basePath: '/agents/foreman/github/' });
    expect((await app.handle(req('/agents/foreman/github')))?.status).toBe(200);
    expect(await app.handle(req('/github-app'))).toBeNull();
  });
});

describe('page headers', () => {
  test('send nosniff and a CSP that allows no script, and forms to GitHub', async () => {
    const { app } = setup({}, { manifest });
    const res = await app.handle(req('/github-app/create', { method: 'POST' }));
    expect(res?.headers.get('x-content-type-options')).toBe('nosniff');
    const csp = res?.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'self' https://github.com");
    expect(/script-src ([^;]+)/.exec(csp)?.[1]).toBe("'none'");
  });

  test('the manifest page posts the manifest with a button, and runs no script', async () => {
    const { app } = setup({}, { manifest });
    const html = (await (await app.handle(req('/github-app/create', { method: 'POST' })))?.text()) ?? '';
    expect(html).not.toContain('<script');
    expect(html).not.toContain('<noscript');
    const form = /<form method="post" action="https:\/\/github\.com\/[^"]+">([\s\S]*?)<\/form>/.exec(html)?.[1] ?? '';
    expect(form).toContain(`<input type="hidden" name="${MANIFEST_FIELD}"`);
    expect(form).toContain('<button class="button" type="submit">Continue to GitHub</button>');
  });
});

describe('renderPage', () => {
  test('renders every page in the host layout, with the status it is sent with', async () => {
    const seen: string[] = [];
    const { app } = setup(
      {},
      {
        manifest,
        authorize: (r) => new URL(r.url).searchParams.has('admin'),
        renderPage: (page, status) => {
          seen.push(`${page.kind} ${status}`);
          return `<p>host ${page.kind}</p>`;
        },
      },
    );
    const home = await app.handle(req('/github-app?admin'));
    expect(home?.status).toBe(200);
    expect(await home?.text()).toBe('<p>host status</p>');
    const refused = await app.handle(req('/github-app'));
    expect(refused?.status).toBe(403);
    expect(await refused?.text()).toBe('<p>host error</p>');
    expect(seen).toEqual(['status 200', 'error 403']);
  });

  test('tells the renderer the request, and that only a request authorize passed is authorized', async () => {
    const seen: { kind: string; status: number; url: string; authorized: boolean }[] = [];
    const { app } = setup(
      {},
      {
        manifest,
        authorize: (r) => new URL(r.url).searchParams.has('admin'),
        renderPage: (page, status, { request, authorized }) => {
          seen.push({ kind: page.kind, status, url: new URL(request.url).search, authorized });
          return undefined;
        },
      },
    );
    await app.handle(req('/github-app?admin'));
    await app.handle(req('/github-app'));
    await app.handle(req('/github-app/nowhere?admin'));
    expect(seen).toEqual([
      { kind: 'status', status: 200, url: '?admin', authorized: true },
      { kind: 'error', status: 403, url: '', authorized: false },
      { kind: 'error', status: 404, url: '?admin', authorized: false },
    ]);
  });

  test('keeps the SDK headers, the CSP among them, on a host page', async () => {
    const { app } = setup({}, { manifest, renderPage: () => '<p>host</p>' });
    const res = await app.handle(req('/github-app'));
    expect(res?.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(res?.headers.get('cache-control')).toBe('no-store');
    expect(res?.headers.get('x-frame-options')).toBe('DENY');
    expect(res?.headers.get('content-security-policy')).toContain("form-action 'self' https://github.com");
  });

  test('undefined keeps the SDK page', async () => {
    const { app } = setup({}, { manifest, renderPage: () => undefined });
    expect(await (await app.handle(req('/github-app')))?.text()).toContain('Create the GitHub App');
  });

  test('a renderer that throws gets the SDK page, with the same status and headers, and the error is logged', async () => {
    const logged = spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const { app } = setup(
        {},
        {
          manifest,
          authorize: () => false,
          renderPage: () => {
            throw new Error('layout broke');
          },
        },
      );
      const res = await app.handle(req('/github-app'));
      expect(res?.status).toBe(403);
      expect(res?.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(res?.headers.get('cache-control')).toBe('no-store');
      expect(await res?.text()).toContain('You are not allowed to set up this GitHub App.');
      expect(logged).toHaveBeenCalledTimes(1);
      expect(String(logged.mock.calls[0]?.[1])).toContain('layout broke');
    } finally {
      logged.mockRestore();
    }
  });

  test('a renderer that returns a non-string, such as a promise, gets the SDK page, and the error is logged', async () => {
    const logged = spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const { app } = setup(
        {},
        {
          manifest,
          renderPage: (async () => '<p>host</p>') as any,
        },
      );
      const res = await app.handle(req('/github-app'));
      expect(res?.status).toBe(200);
      expect(res?.headers.get('content-security-policy')).toContain("default-src 'none'");
      const html = (await res?.text()) ?? '';
      expect(html).toContain('Create the GitHub App');
      expect(html).not.toContain('[object Promise]');
      expect(logged).toHaveBeenCalledTimes(1);
      expect(String(logged.mock.calls[0]?.[1])).toContain('renderPage returned object, not a string');
    } finally {
      logged.mockRestore();
    }
  });

  test('a host-rendered page still gets the CSP that allows no script', async () => {
    const { app } = setup({}, { manifest, renderPage: () => '<p>host</p>' });
    const csp = (await app.handle(req('/github-app')))?.headers.get('content-security-policy') ?? '';
    expect(/script-src ([^;]+)/.exec(csp)?.[1]).toBe("'none'");
  });

  test('a host manifest form built from the page and the exported names posts the manifest', async () => {
    const { app } = setup(
      {},
      {
        manifest,
        renderPage: (p) =>
          p.kind === 'redirect-form'
            ? `<form method="post" action="${escapeHtml(p.action)}"><input type="hidden" name="${MANIFEST_FIELD}" value="${escapeHtml(p.manifest)}"><button type="submit">Continue to GitHub</button></form>`
            : undefined,
      },
    );
    const html = (await (await app.handle(req('/github-app/create', { method: 'POST' })))?.text()) ?? '';
    expect(html).toContain('<form method="post" action="https://github.com/');
    expect(html).toContain('<button type="submit">Continue to GitHub</button></form>');
    const value = new RegExp(`name="${MANIFEST_FIELD}" value="([^"]+)"`).exec(html)?.[1] ?? '';
    const decoded = value.replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c)));
    expect(JSON.parse(decoded).name).toBe('foreman');
  });
});

describe('GET /app', () => {
  const routes = {
    'GET /app': { body: { id: 42, slug: 'foreman-bot', permissions: { issues: 'write', metadata: 'read' } } },
    'GET /orgs/astropods/installation': { body: { id: 9, account: { login: 'astropods' } } },
    'GET /app/installations/9': { body: { id: 9, account: { login: 'astropods' }, permissions: { issues: 'write', metadata: 'read' } } },
  };
  const appCalls = (calls: { method: string; path: string }[]) => calls.filter((c) => c.method === 'GET' && c.path === '/app').length;

  test('status() reads it once, fresh, for the ID, slug and requested permissions', async () => {
    const { app, gh } = setup(routes, { credentials: provided, manifest });
    const s = await app.status();
    expect(s).toMatchObject({ appId: '42', slug: 'foreman-bot', ready: true });
    expect(s.permissions?.requested).toEqual({ issues: 'write', metadata: 'read' });
    expect(appCalls(gh.calls)).toBe(1);
  });

  test('a failed read is reported, not kept: the next status() reads again', async () => {
    let fail = true;
    const { app } = setup(
      {
        ...routes,
        'GET /app': () => (fail ? { status: 503, body: { message: 'unavailable' } } : routes['GET /app']),
      },
      { credentials: provided, manifest },
    );
    const down = await app.status();
    expect(down).toMatchObject({ ready: false, error: expect.stringContaining('HTTP 503') });
    expect(down.appId).toBeUndefined();

    fail = false;
    expect(await app.status()).toMatchObject({ appId: '42', slug: 'foreman-bot', ready: true });
  });

  test('a created app reports the ID and slug it was stored with', async () => {
    const { app } = setup(
      { ...routes, 'GET /app': { body: { id: 1, slug: 'renamed-on-github' } } },
      { manifest, store: withState({ app: { appId: '1', slug: 's', privateKey: keys.privateKey, clientId: 'Iv1' } }) },
    );
    expect(await app.status()).toMatchObject({ appId: '1', slug: 's' });
  });
});

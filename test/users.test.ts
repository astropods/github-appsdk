import { describe, expect, test } from 'bun:test';
import { type GitHubAppOptions, SignInRequiredError, createGitHubApp, memorySecretStore } from '../src';
import { signState } from '../src/state';
import { type Call, fakeGitHub, keys } from './helpers';

const HOUR = 60 * 60 * 1000;
const T0 = 1_800_000_000_000;
const PUBLIC = 'https://foreman.example';
const manifest = { name: 'foreman', permissions: { issues: 'write' } } as const;
const app0 = { appId: '1', slug: 'foreman', privateKey: keys.privateKey, clientId: 'Iv1.abc', clientSecret: 'cs' };
const created = () => memorySecretStore({ 'github-app': JSON.stringify({ app: app0, stateSecret: 'sekrit' }) });

const grant = (token: string, refresh = `ghr_${token}`) => ({
  body: { access_token: token, expires_in: 8 * 3600, refresh_token: refresh, refresh_token_expires_in: 180 * 86400 },
});

function setup(routes: Parameters<typeof fakeGitHub>[0], over: Partial<GitHubAppOptions> = {}) {
  const gh = fakeGitHub({ 'GET /user': { body: { login: 'octocat', id: 7 } }, ...routes });
  let now = T0;
  const secrets = over.store ?? created();
  const signedIn: string[] = [];
  const app = createGitHubApp({
    owner: 'astropods',
    manifest,
    publicUrl: PUBLIC,
    authorize: () => false,
    userSignIn: true,
    onUserSignIn: (k, u) => {
      signedIn.push(`${k}=${u.login}`);
    },
    fetch: gh.impl,
    now: () => now,
    ...over,
    store: secrets,
  });
  return { app, gh, secrets, signedIn, tick: (ms: number) => (now += ms) };
}

const stateOf = (url: string) => new URL(url).searchParams.get('state') ?? '';
const callback = (state: string, extra = 'code=c0de') =>
  new Request(`${PUBLIC}/github-app/user/callback?${extra}&state=${encodeURIComponent(state)}`);

describe('signInUrl', () => {
  test("points at GitHub's authorize page with this app's client and callback", async () => {
    const { app } = setup({});
    const url = new URL(await app.users.signInUrl('U123'));
    expect(`${url.origin}${url.pathname}`).toBe('https://github.com/login/oauth/authorize');
    expect(url.searchParams.get('client_id')).toBe('Iv1.abc');
    expect(url.searchParams.get('redirect_uri')).toBe(`${PUBLIC}/github-app/user/callback`);
    expect(url.searchParams.get('prompt')).toBe('select_account');
    expect(url.searchParams.get('state')).toContain('.');
  });

  test('refuses when sign-in is off, or the app has no OAuth client', async () => {
    await expect(setup({}, { userSignIn: false }).app.users.signInUrl('U1')).rejects.toThrow(/sign-in is off/);
    const noClient = memorySecretStore({
      'github-app': JSON.stringify({ app: { ...app0, clientId: undefined, clientSecret: undefined } }),
    });
    await expect(setup({}, { store: noClient }).app.users.signInUrl('U1')).rejects.toThrow(/client ID and secret/);
    const provided = { appId: '1', privateKey: keys.privateKey };
    await expect(setup({}, { credentials: provided, store: memorySecretStore() }).app.users.signInUrl('U1')).rejects.toThrow(
      /clientId and clientSecret/,
    );
  });

  test('needs the public URL when it is a function of the request', async () => {
    const { app } = setup({}, { publicUrl: () => PUBLIC });
    await expect(app.users.signInUrl('U1')).rejects.toThrow(/needs the public URL/);
    expect(await app.users.signInUrl('U1', PUBLIC)).toContain('redirect_uri=');
  });

  test('rejects empty, huge or control-character keys', async () => {
    const { app } = setup({});
    await expect(app.users.signInUrl('')).rejects.toThrow(/user key/);
    await expect(app.users.signInUrl('x'.repeat(257))).rejects.toThrow(/user key/);
    await expect(app.users.signInUrl('a\nb')).rejects.toThrow(/user key/);
  });
});

describe('the sign-in callback', () => {
  test('stores the token under the key, reports who signed in, and skips authorize', async () => {
    const { app, gh, secrets, signedIn } = setup({ 'POST /login/oauth/access_token': grant('ghu_one') });
    const res = await app.handle(callback(stateOf(await app.users.signInUrl('U123'))));

    expect(res?.status).toBe(200);
    expect(await res?.text()).toContain('@octocat');
    expect(signedIn).toEqual(['U123=octocat']);
    expect(await app.users.token('U123')).toBe('ghu_one');
    expect(await app.users.get('U123')).toEqual({ login: 'octocat', id: 7, expiresAt: T0 + 8 * HOUR });
    expect(JSON.parse((await secrets.get('user:U123')) ?? '{}').refreshToken).toBe('ghr_ghu_one');

    const exchange = gh.calls.find((c) => c.path === '/login/oauth/access_token') as Call;
    expect(exchange.body).toEqual({
      client_id: 'Iv1.abc',
      client_secret: 'cs',
      code: 'c0de',
      redirect_uri: `${PUBLIC}/github-app/user/callback`,
    });
  });

  test('a link works once', async () => {
    const { app } = setup({ 'POST /login/oauth/access_token': grant('ghu_one') });
    const state = stateOf(await app.users.signInUrl('U123'));
    expect((await app.handle(callback(state)))?.status).toBe(200);
    const again = await app.handle(callback(state));
    expect(again?.status).toBe(400);
    expect(await again?.text()).toContain('already used');
  });

  test('a link expires after ten minutes', async () => {
    const { app, tick } = setup({ 'POST /login/oauth/access_token': grant('ghu_one') });
    const state = stateOf(await app.users.signInUrl('U123'));
    tick(10 * 60 * 1000 + 1);
    expect((await app.handle(callback(state)))?.status).toBe(400);
  });

  test('refuses a forged state, and a setup state passed off as a sign-in', async () => {
    const { app, gh } = setup({ 'POST /login/oauth/access_token': grant('ghu_one') });
    const forged = signState('not-the-secret', T0, { p: 'user' });
    expect((await app.handle(callback(forged)))?.status).toBe(400);
    const setupState = signState('sekrit', T0);
    expect((await app.handle(callback(setupState)))?.status).toBe(400);
    expect(gh.calls).toEqual([]);
  });

  test('a cancelled sign-in stores nothing', async () => {
    const { app, gh } = setup({});
    const state = stateOf(await app.users.signInUrl('U123'));
    const res = await app.handle(callback(state, 'error=access_denied'));
    expect(res?.status).toBe(400);
    expect(await res?.text()).toContain('cancelled');
    expect(gh.calls).toEqual([]);
    await expect(app.users.token('U123')).rejects.toBeInstanceOf(SignInRequiredError);
  });

  test("GitHub's refusal is shown, and nothing is stored", async () => {
    const { app } = setup({
      'POST /login/oauth/access_token': { body: { error: 'bad_verification_code', error_description: 'The code is incorrect' } },
    });
    const res = await app.handle(callback(stateOf(await app.users.signInUrl('U123'))));
    expect(res?.status).toBe(502);
    expect(await res?.text()).toContain('The code is incorrect');
    expect(await app.users.get('U123')).toBeNull();
  });

  test('signing in again replaces and revokes the old token', async () => {
    let n = 0;
    const { app, gh } = setup({
      'POST /login/oauth/access_token': () => grant(`ghu_${++n}`),
      'DELETE /applications/Iv1.abc/token': { status: 204, body: {} },
    });
    await app.handle(callback(stateOf(await app.users.signInUrl('U123'))));
    await app.handle(callback(stateOf(await app.users.signInUrl('U123'))));
    expect(await app.users.token('U123')).toBe('ghu_2');
    expect(gh.calls.find((c) => c.method === 'DELETE')?.body).toEqual({ access_token: 'ghu_1' });
  });

  test('is not served when sign-in is off', async () => {
    const { app } = setup({}, { userSignIn: false });
    expect((await app.handle(callback('x')))?.status).toBe(404);
  });
});

describe('users.token', () => {
  async function signedIn(routes: Parameters<typeof fakeGitHub>[0] = {}) {
    const s = setup({ 'POST /login/oauth/access_token': grant('ghu_one'), ...routes });
    await s.app.handle(callback(stateOf(await s.app.users.signInUrl('U123'))));
    return s;
  }

  test('someone who never signed in has to', async () => {
    const { app } = setup({});
    await expect(app.users.token('U9')).rejects.toBeInstanceOf(SignInRequiredError);
  });

  test('renews a token close to expiry, once for concurrent callers', async () => {
    const s = await signedIn();
    let refreshes = 0;
    // A second instance on the same store, later, whose GitHub answers the refresh.
    const refreshing = fakeGitHub({
      'POST /login/oauth/access_token': (c) => {
        refreshes++;
        expect(c.body?.grant_type).toBe('refresh_token');
        expect(c.body?.refresh_token).toBe('ghr_ghu_one');
        return grant('ghu_two', 'ghr_two');
      },
    });
    const app = createGitHubApp({
      owner: 'astropods',
      manifest,
      publicUrl: PUBLIC,
      authorize: () => false,
      userSignIn: true,
      fetch: refreshing.impl,
      now: () => T0 + 8 * HOUR - 60_000,
      store: s.secrets,
    });
    const tokens = await Promise.all([app.users.token('U123'), app.users.token('U123'), app.users.token('U123')]);
    expect(tokens).toEqual(['ghu_two', 'ghu_two', 'ghu_two']);
    expect(refreshes).toBe(1);
    expect(JSON.parse((await s.secrets.get('user:U123')) ?? '{}').refreshToken).toBe('ghr_two');
  });

  test('a refused refresh token means signing in again, and forgets the old one', async () => {
    const s = await signedIn();
    const app = createGitHubApp({
      owner: 'astropods',
      manifest,
      publicUrl: PUBLIC,
      authorize: () => false,
      userSignIn: true,
      fetch: fakeGitHub({ 'POST /login/oauth/access_token': { body: { error: 'bad_refresh_token' } } }).impl,
      now: () => T0 + 9 * HOUR,
      store: s.secrets,
    });
    await expect(app.users.token('U123')).rejects.toBeInstanceOf(SignInRequiredError);
    expect(await s.secrets.get('user:U123')).toBeUndefined();
  });

  test('another refresh failure keeps the sign-in', async () => {
    const s = await signedIn();
    const app = createGitHubApp({
      owner: 'astropods',
      manifest,
      publicUrl: PUBLIC,
      authorize: () => false,
      userSignIn: true,
      fetch: fakeGitHub({ 'POST /login/oauth/access_token': { status: 503, body: {} } }).impl,
      now: () => T0 + 9 * HOUR,
      store: s.secrets,
    });
    await expect(app.users.token('U123')).rejects.toThrow(/HTTP 503/);
    expect(await s.secrets.get('user:U123')).toBeDefined();
  });

  test('signOut forgets and revokes', async () => {
    const s = await signedIn({ 'DELETE /applications/Iv1.abc/token': { status: 204, body: {} } });
    await s.app.users.signOut('U123');
    expect(await s.app.users.get('U123')).toBeNull();
    const revoke = s.gh.calls.find((c) => c.method === 'DELETE') as Call;
    expect(revoke.body).toEqual({ access_token: 'ghu_one' });
  });
});

describe('the manifest', () => {
  test('registers the sign-in callback only when sign-in is on', async () => {
    const post = () =>
      new Request(`${PUBLIC}/github-app/create`, { method: 'POST', headers: { origin: PUBLIC } });
    const on = setup({}, { store: memorySecretStore(), authorize: () => true });
    const off = setup({}, { store: memorySecretStore(), authorize: () => true, userSignIn: false });
    const manifestOf = async (res: Response | null) => {
      const html = (await res?.text()) ?? '';
      const raw = /name="manifest" value="([^"]+)"/.exec(html)?.[1] ?? '';
      return JSON.parse(raw.replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c))));
    };
    const m = await manifestOf(await on.app.handle(post()));
    expect(m.callback_urls).toEqual([`${PUBLIC}/github-app/user/callback`]);
    expect(m.request_oauth_on_install).toBe(false);
    expect((await manifestOf(await off.app.handle(post()))).callback_urls).toBeUndefined();
  });
});

describe('sign-in under concurrency, restarts and failures', () => {
  /** A fake GitHub whose refresh answer waits until the test releases it. */
  function heldRefresh() {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    return { gate, release: () => release() };
  }

  async function signedInAt(expiresSoon: boolean) {
    const secrets = created();
    const s = setup({ 'POST /login/oauth/access_token': grant('ghu_one') }, { store: secrets });
    await s.app.handle(callback(stateOf(await s.app.users.signInUrl('U123'))));
    return { secrets, later: expiresSoon ? T0 + 8 * HOUR - 60_000 : T0 };
  }

  test('a sign-out during a renewal stays signed out, and the renewed token is revoked', async () => {
    const { secrets, later } = await signedInAt(true);
    const held = heldRefresh();
    const revoked: unknown[] = [];
    const gh = fakeGitHub({
      'POST /login/oauth/access_token': () => grant('ghu_renewed'),
      'DELETE /applications/Iv1.abc/token': (c: Call) => {
        revoked.push(c.body?.access_token);
        return { status: 204, body: {} };
      },
    });
    // Hold the refresh's answer until after the sign-out.
    const slow = (async (input: string | URL | Request, init?: RequestInit) => {
      if (String(input).endsWith('/login/oauth/access_token')) await held.gate;
      return gh.impl(input, init);
    }) as typeof fetch;
    const raced = createGitHubApp({
      owner: 'astropods',
      manifest,
      publicUrl: PUBLIC,
      authorize: () => false,
      userSignIn: true,
      fetch: slow,
      now: () => later,
      store: secrets,
    });

    const renewing = raced.users.token('U123');
    await Bun.sleep(5);
    await raced.users.signOut('U123');
    held.release();

    await expect(renewing).rejects.toBeInstanceOf(SignInRequiredError);
    expect(await secrets.get('user:U123')).toBeUndefined();
    expect(revoked).toEqual(['ghu_one', 'ghu_renewed']);
  });

  test('signing in again during a renewal keeps the new sign-in', async () => {
    const { secrets, later } = await signedInAt(true);
    const held = heldRefresh();
    const revoked: unknown[] = [];
    let exchanges = 0;
    const gh = fakeGitHub({
      'GET /user': { body: { login: 'other-account', id: 8 } },
      'POST /login/oauth/access_token': (c) => {
        if (c.body?.grant_type === 'refresh_token') return grant('ghu_old_renewed');
        exchanges++;
        return grant('ghu_new_account');
      },
      'DELETE /applications/Iv1.abc/token': (c) => {
        revoked.push(c.body?.access_token);
        return { status: 204, body: {} };
      },
    });
    const slow = (async (input: string | URL | Request, init?: RequestInit) => {
      const body = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
      if (body.grant_type === 'refresh_token') await held.gate;
      return gh.impl(input, init);
    }) as typeof fetch;
    const app = createGitHubApp({
      owner: 'astropods',
      manifest,
      publicUrl: PUBLIC,
      authorize: () => false,
      userSignIn: true,
      fetch: slow,
      now: () => later,
      store: secrets,
    });

    const renewing = app.users.token('U123');
    await Bun.sleep(5);
    await app.handle(callback(stateOf(await app.users.signInUrl('U123'))));
    held.release();

    expect(await renewing).toBe('ghu_new_account');
    expect(exchanges).toBe(1);
    expect(await app.users.get('U123')).toMatchObject({ login: 'other-account' });
    expect(revoked).toContain('ghu_old_renewed');
  });

  test('concurrent first links on a fresh store all work', async () => {
    const secrets = memorySecretStore({ 'github-app': JSON.stringify({ app: app0 }) });
    const { app } = setup({ 'POST /login/oauth/access_token': grant('ghu_x') }, { store: secrets });
    const urls = await Promise.all(['U1', 'U2', 'U3'].map((k) => app.users.signInUrl(k)));
    for (const url of urls) expect((await app.handle(callback(stateOf(url))))?.status).toBe(200);
    for (const k of ['U1', 'U2', 'U3']) expect(await app.users.get(k)).not.toBeNull();
  });

  test('a failing onUserSignIn still shows the sign-in as done', async () => {
    const { app } = setup(
      { 'POST /login/oauth/access_token': grant('ghu_one') },
      {
        onUserSignIn: () => {
          throw new Error('Slack is down: internal detail');
        },
      },
    );
    const res = await app.handle(callback(stateOf(await app.users.signInUrl('U123'))));
    expect(res?.status).toBe(200);
    expect(await res?.text()).not.toContain('internal detail');
    expect(await app.users.token('U123')).toBe('ghu_one');
  });

  test("the state in the link doesn't carry the user key", async () => {
    const { app } = setup({});
    const state = stateOf(await app.users.signInUrl('U0SECRETKEY'));
    const payload = Buffer.from(state.split('.')[0] ?? '', 'base64url').toString('utf8');
    expect(payload).not.toContain('U0SECRETKEY');
  });

  test('a link works once across restarts sharing the store', async () => {
    const secrets = created();
    const first = setup({ 'POST /login/oauth/access_token': grant('ghu_one') }, { store: secrets });
    const state = stateOf(await first.app.users.signInUrl('U123'));
    expect((await first.app.handle(callback(state)))?.status).toBe(200);
    const restarted = setup({ 'POST /login/oauth/access_token': grant('ghu_two') }, { store: secrets });
    expect((await restarted.app.handle(callback(state)))?.status).toBe(400);
  });
});

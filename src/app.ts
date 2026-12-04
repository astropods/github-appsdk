/**
 * An agent running as a GitHub App. Either the app's credentials are passed in
 * (an app made once and reused, so a redeploy never makes another), or a
 * person creates it from the setup page through GitHub's manifest flow and the
 * credentials go to the store. Either way the app is installed by an owner of
 * the account, by hand, and `token()` then mints installation tokens.
 */

import {
  type Endpoints,
  GitHubAppError,
  type InstallationToken,
  convertManifestCode,
  createInstallationToken,
  findInstallation,
  getApp,
  getInstallation,
} from './github.js';
import { appJwt, normalizePrivateKey } from './jwt.js';
import { type ManifestOptions, type OwnerType, buildManifest, installUrl, manifestPostUrl } from './manifest.js';
import { type Page, page } from './pages.js';
import { newStateSecret, signState, verifyState } from './state.js';
import { type CredentialStore, type StoredState, memoryStore } from './store.js';

/** An app made beforehand, passed in as configuration. */
export interface ProvidedCredentials {
  appId: string;
  /** The app's PEM private key. Literal `\n` escapes are accepted. */
  privateKey: string;
  /** Skips looking the installation up. */
  installationId?: number;
}

export interface GitHubAppOptions {
  /** The organization or user the app is installed on. */
  owner: string;
  /** Default `organization`. */
  ownerType?: OwnerType;
  /** Use this app instead of creating one. The setup page then never offers to create one. */
  credentials?: ProvidedCredentials;
  /** Where a created app's credentials, and the installation, are kept. In memory by default. */
  store?: CredentialStore;
  /** What the setup page asks GitHub to create. Needed unless `credentials` is given. */
  manifest?: ManifestOptions;
  /**
   * The public URL a browser reaches this agent at, with no trailing slash. A
   * function gets the request, for deployments whose URL is only known then.
   */
  publicUrl: string | ((req: Request) => string);
  /** Who may use the setup page. The SDK refuses every setup request this rejects. */
  authorize: (req: Request) => boolean | Promise<boolean>;
  /** Path the setup page is served under. Default `/github-app`. */
  basePath?: string;
  /** Default https://api.github.com. */
  apiUrl?: string;
  /** Default https://github.com. */
  webUrl?: string;
  fetch?: typeof fetch;
  now?: () => number;
}

export type AppSource = 'provided' | 'created' | 'none';

export interface AppStatus {
  /** Where the app's credentials came from, or `none` before one exists. */
  source: AppSource;
  appId?: string;
  slug?: string;
  installationId?: number;
  /** True once the app is installed on the owner and a token can be minted. */
  ready: boolean;
  /** Where an owner installs the app, when it exists. */
  installUrl?: string;
  /** Why the status could not be fully read, e.g. GitHub was unreachable. */
  error?: string;
}

export interface GitHubApp {
  /** An installation token for the owner, cached until about five minutes before it expires. */
  token(): Promise<string>;
  /** The token with its expiry, for handing to another process. */
  installationToken(): Promise<InstallationToken>;
  status(): Promise<AppStatus>;
  /**
   * Serves the setup page and GitHub's redirects under `basePath`. Returns null
   * for any other path, so it can sit in front of an existing handler.
   */
  handle(req: Request): Promise<Response | null>;
}

/** Tokens are renewed this long before they expire. */
const REFRESH_MARGIN_MS = 5 * 60 * 1000;

export class NotReadyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NotReadyError';
  }
}

export function createGitHubApp(opts: GitHubAppOptions): GitHubApp {
  if (!opts.credentials && !opts.manifest) {
    throw new Error('createGitHubApp needs either credentials or a manifest');
  }
  const ownerType = opts.ownerType ?? 'organization';
  const basePath = (opts.basePath ?? '/github-app').replace(/\/+$/, '');
  const webUrl = (opts.webUrl ?? 'https://github.com').replace(/\/+$/, '');
  const ep: Endpoints = {
    apiUrl: (opts.apiUrl ?? 'https://api.github.com').replace(/\/+$/, ''),
    fetch: opts.fetch ?? fetch,
  };
  const now = opts.now ?? Date.now;
  const store = opts.store ?? memoryStore();
  const provided = opts.credentials
    ? { ...opts.credentials, privateKey: normalizePrivateKey(opts.credentials.privateKey) }
    : null;

  let cached: InstallationToken | null = null;
  let minting: Promise<InstallationToken> | null = null;
  let providedSlug: string | null = null;

  interface Creds {
    appId: string;
    privateKey: string;
    source: AppSource;
    slug?: string;
  }

  async function creds(state?: StoredState): Promise<Creds | null> {
    if (provided) return { appId: provided.appId, privateKey: provided.privateKey, source: 'provided' };
    const app = (state ?? (await store.load())).app;
    return app ? { ...app, source: 'created' } : null;
  }

  const jwtFor = (c: Creds) => appJwt(c.appId, c.privateKey, Math.floor(now() / 1000));

  async function slugOf(c: Creds): Promise<string> {
    if (c.slug) return c.slug;
    if (!providedSlug) providedSlug = (await getApp(ep, jwtFor(c))).slug;
    return providedSlug;
  }

  /** The installation on the owner: configured, remembered, or looked up and remembered. */
  async function installationId(c: Creds, state: StoredState): Promise<number | null> {
    if (provided?.installationId) return provided.installationId;
    if (state.installationId) return state.installationId;
    const found = await findInstallation(ep, jwtFor(c), opts.owner);
    if (!found) return null;
    await store.save({ ...(await store.load()), installationId: found.id });
    return found.id;
  }

  async function mint(): Promise<InstallationToken> {
    const state = await store.load();
    const c = await creds(state);
    if (!c) throw new NotReadyError(`no GitHub App yet: open ${basePath} to create one`);
    const id = await installationId(c, state);
    if (!id) {
      throw new NotReadyError(`the GitHub App is not installed on ${opts.owner}: open ${basePath} to install it`);
    }
    try {
      return await createInstallationToken(ep, jwtFor(c), id);
    } catch (err) {
      // A remembered installation that GitHub no longer knows was removed:
      // forget it, so the next call looks again instead of failing forever.
      if (err instanceof GitHubAppError && err.status === 404 && !provided?.installationId) {
        const latest = await store.load();
        if (latest.installationId === id) await store.save({ ...latest, installationId: undefined });
      }
      throw err;
    }
  }

  async function installationToken(): Promise<InstallationToken> {
    if (cached && cached.expiresAt - REFRESH_MARGIN_MS > now()) return cached;
    if (!minting) {
      minting = mint()
        .then((t) => {
          cached = t;
          return t;
        })
        .finally(() => {
          minting = null;
        });
    }
    return minting;
  }

  async function status(): Promise<AppStatus> {
    const state = await store.load();
    const c = await creds(state);
    if (!c) return { source: 'none', ready: false };
    const out: AppStatus = { source: c.source, appId: c.appId, ready: false };
    try {
      out.slug = await slugOf(c);
      out.installUrl = installUrl(webUrl, out.slug);
      const id = await installationId(c, state);
      if (id) {
        out.installationId = id;
        out.ready = true;
      }
    } catch (err) {
      out.error = err instanceof Error ? err.message : String(err);
    }
    return out;
  }

  async function stateSecret(): Promise<string> {
    const state = await store.load();
    if (state.stateSecret) return state.stateSecret;
    const secret = newStateSecret();
    await store.save({ ...state, stateSecret: secret });
    return secret;
  }

  const publicUrl = (req: Request) =>
    (typeof opts.publicUrl === 'function' ? opts.publicUrl(req) : opts.publicUrl).replace(/\/+$/, '');

  const redirect = (to: string) => new Response(null, { status: 303, headers: { Location: to } });
  const html = (p: Page, status = 200) =>
    new Response(page(p), {
      status,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
      },
    });

  /** A cross-site form can't start setup: a browser marks it, and it carries another Origin. */
  function sameOrigin(req: Request): boolean {
    const site = req.headers.get('sec-fetch-site');
    if (site && site !== 'same-origin' && site !== 'none') return false;
    const origin = req.headers.get('origin');
    if (!origin) return true;
    try {
      return new URL(origin).origin === new URL(publicUrl(req)).origin;
    } catch {
      return false;
    }
  }

  async function home(req: Request): Promise<Response> {
    const s = await status();
    return html({ kind: 'status', status: s, owner: opts.owner, createPath: `${basePath}/create`, publicUrl: publicUrl(req) });
  }

  async function create(req: Request): Promise<Response> {
    if (!sameOrigin(req)) return html({ kind: 'error', message: 'Setup has to start from this page.' }, 403);
    if (await creds()) {
      return html({ kind: 'error', message: 'A GitHub App is already set up. Remove it before creating another.' }, 409);
    }
    const base = publicUrl(req);
    const manifest = buildManifest(opts.manifest as ManifestOptions, {
      homeUrl: base,
      redirectUrl: `${base}${basePath}/callback`,
      setupUrl: `${base}${basePath}/installed`,
    });
    return html({
      kind: 'redirect-form',
      action: manifestPostUrl(webUrl, opts.owner, ownerType, signState(await stateSecret(), now())),
      manifest: JSON.stringify(manifest),
    });
  }

  async function callback(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const secret = (await store.load()).stateSecret;
    if (!secret || !verifyState(secret, url.searchParams.get('state'), now())) {
      return html({ kind: 'error', message: 'This setup link is not valid or has expired. Start again.' }, 400);
    }
    const code = url.searchParams.get('code');
    if (!code) return html({ kind: 'error', message: 'GitHub sent no code. Start again.' }, 400);
    if (await creds()) return redirect(`${publicUrl(req)}${basePath}`);
    let app: Awaited<ReturnType<typeof convertManifestCode>>;
    try {
      app = await convertManifestCode(ep, code);
    } catch (err) {
      return html({ kind: 'error', message: err instanceof Error ? err.message : String(err) }, 502);
    }
    app.privateKey = normalizePrivateKey(app.privateKey);
    const state = await store.load();
    // A fresh secret so the state that brought this callback can't be used again.
    await store.save({ ...state, app, installationId: undefined, stateSecret: newStateSecret() });
    cached = null;
    return redirect(installUrl(webUrl, app.slug));
  }

  async function installed(req: Request): Promise<Response> {
    const raw = new URL(req.url).searchParams.get('installation_id');
    const id = raw && /^\d+$/.test(raw) ? Number(raw) : null;
    const c = await creds();
    if (id && c) {
      // Only an installation of this app, on the configured owner, is kept.
      try {
        const inst = await getInstallation(ep, jwtFor(c), id);
        if (inst.account?.login.toLowerCase() !== opts.owner.toLowerCase()) {
          return html(
            { kind: 'error', message: `The app was installed on ${inst.account?.login ?? 'another account'}, not ${opts.owner}. Install it on ${opts.owner}.` },
            400,
          );
        }
        if (!provided?.installationId) await store.save({ ...(await store.load()), installationId: id });
        cached = null;
      } catch (err) {
        return html({ kind: 'error', message: err instanceof Error ? err.message : String(err) }, 502);
      }
    }
    return redirect(`${publicUrl(req)}${basePath}`);
  }

  async function handle(req: Request): Promise<Response | null> {
    const { pathname } = new URL(req.url);
    if (pathname !== basePath && !pathname.startsWith(`${basePath}/`)) return null;
    const route = pathname.slice(basePath.length).replace(/\/+$/, '') || '/';
    const known =
      (route === '/' && req.method === 'GET') ||
      (route === '/create' && req.method === 'POST' && !provided) ||
      (route === '/callback' && req.method === 'GET' && !provided) ||
      (route === '/installed' && req.method === 'GET');
    if (!known) return html({ kind: 'error', message: 'Not found.' }, 404);
    if (!(await opts.authorize(req))) {
      return html({ kind: 'error', message: 'You are not allowed to set up this GitHub App.' }, 403);
    }
    if (route === '/create') return create(req);
    if (route === '/callback') return callback(req);
    if (route === '/installed') return installed(req);
    return home(req);
  }

  return {
    token: async () => (await installationToken()).token,
    installationToken,
    status,
    handle,
  };
}

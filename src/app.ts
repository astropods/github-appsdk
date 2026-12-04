/**
 * An agent running as a GitHub App. Either the app's credentials are passed in
 * (an app made once and reused, so a redeploy never makes another), or a
 * person creates it from the setup page through GitHub's manifest flow and the
 * credentials go to the store. Either way the app is installed by an owner of
 * the account, by hand, and `token()` then mints installation tokens.
 */

import { randomBytes, timingSafeEqual } from 'node:crypto';
import {
  type Endpoints,
  GitHubAppError,
  type GitHubUser,
  type InstallationToken,
  type Permissions,
  type UserTokenGrant,
  convertManifestCode,
  createInstallationToken,
  exchangeUserCode,
  findInstallation,
  getApp,
  getAuthenticatedUser,
  getInstallation,
  refreshUserToken,
  revokeUserToken,
} from './github.js';
import { appJwt, normalizePrivateKey } from './jwt.js';
import { type ManifestOptions, type OwnerType, buildManifest, installUrl, manifestPostUrl } from './manifest.js';
import { type Page, page } from './pages.js';
import { type SecretStore, memorySecretStore } from './secrets.js';
import { type StatePayload, newStateSecret, readState, signState, verifyState } from './state.js';
import { type StoredState, stateStore } from './store.js';

/** An app made beforehand, passed in as configuration. */
export interface ProvidedCredentials {
  appId: string;
  /** The app's PEM private key. Literal `\n` escapes are accepted. */
  privateKey: string;
  /** Skips looking the installation up. */
  installationId?: number;
  /** The app's OAuth client ID and secret. Needed only for user sign-in. */
  clientId?: string;
  clientSecret?: string;
}

export interface GitHubAppOptions {
  /** The organization or user the app is installed on. */
  owner: string;
  /** Default `organization`. */
  ownerType?: OwnerType;
  /** Use this app instead of creating one. The setup page then never offers to create one. */
  credentials?: ProvidedCredentials;
  /**
   * Where secrets are kept: a created app's credentials, the installation, and
   * the tokens of people who signed in. In memory by default. Use
   * `encryptedFileStore` to keep them across restarts, or your own `SecretStore`.
   */
  store?: SecretStore;
  /** What the setup page asks GitHub to create. Needed unless `credentials` is given. */
  manifest?: ManifestOptions;
  /**
   * The public URL a browser reaches this agent at. Every link the SDK hands
   * GitHub is built on it, including where GitHub sends the one-time code that
   * hands over a new app's private key, so prefer a fixed string from
   * configuration.
   *
   * A function gets the request, for deployments whose URL is only known
   * then. It needs `allowedOrigins`. Never build it from the Host or
   * X-Forwarded-* headers unless a proxy in front overwrites them: a client
   * sets those.
   */
  publicUrl: string | ((req: Request) => string);
  /**
   * The only origins `publicUrl` may resolve to, e.g. `['https://agent.example']`.
   * Required when `publicUrl` is a function. A request whose public URL
   * resolves anywhere else is refused, so a forged Host can't point GitHub's
   * redirects at another site. A string `publicUrl` is its own allowed origin.
   */
  allowedOrigins?: string[];
  /** Who may use the setup page. The SDK refuses every setup request this rejects. */
  authorize: (req: Request) => boolean | Promise<boolean>;
  /** Path the setup page is served under. Default `/github-app`. */
  basePath?: string;
  /**
   * Let people sign in to GitHub through the app, so it can act as them with
   * `users.token()`. Off by default. A created app gets the sign-in callback
   * registered; a provided app needs it added on its settings page, and its
   * `clientId` and `clientSecret` passed in.
   */
  userSignIn?: boolean;
  /**
   * Called after a person signs in, e.g. to tell them in chat. The sign-in is
   * already saved, so an error it throws is ignored rather than shown to them
   * as a failed sign-in: handle and report your own errors.
   */
  onUserSignIn?: (userKey: string, user: GitHubUser) => void | Promise<void>;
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
  /** The app's permissions, once it is installed. */
  permissions?: PermissionStatus;
  /** Why the status could not be fully read, e.g. GitHub was unreachable. */
  error?: string;
}

export interface PermissionStatus {
  /** What the installation has accepted. This is what tokens get. */
  granted: Permissions;
  /**
   * What the app asks for on GitHub now. It differs from `granted` while a
   * change waits for an owner to accept it on the installation.
   */
  requested: Permissions;
  /**
   * What `manifest.permissions` asks for that the installation lacks or has
   * at a lower level. The manifest only applies when the app is created, so
   * this is how an app that has drifted from the code shows up.
   */
  missing: Permissions;
}

const LEVEL: Record<string, number> = { read: 1, write: 2, admin: 3 };

/** What `wanted` asks for that `granted` lacks or has at a lower level. */
export function missingPermissions(wanted: Permissions, granted: Permissions): Permissions {
  const out: Permissions = {};
  for (const [name, level] of Object.entries(wanted)) {
    if ((LEVEL[granted[name] ?? ''] ?? 0) < (LEVEL[level] ?? 0)) out[name] = level;
  }
  return out;
}

/** A person who signed in through the app. */
export interface SignedInUser extends GitHubUser {
  /** When their token stops working unless renewed, in milliseconds since the epoch. */
  expiresAt?: number;
}

export interface SignOutResult {
  /** Whether they were signed in. */
  signedOut: boolean;
  /** Whether GitHub confirmed the token is revoked. True when there was nothing to revoke. */
  revoked: boolean;
  error?: string;
}

export interface SignInUrlOptions {
  /**
   * Who the link is for, as the person should recognize it, e.g.
   * `Slack user @alice`. The confirm page shows it. Never put in the URL.
   */
  label?: string;
  /** Needed when the app's `publicUrl` is a function of the request. */
  publicUrl?: string;
}

/** People who sign in to GitHub through the app, each under a key the caller picks. */
export interface GitHubAppUsers {
  /**
   * A link that signs this person in. It works once, for ten minutes. Send it
   * only to that person, privately. After GitHub sign-in, the page asks
   * whoever opened it to confirm linking their GitHub account to `label`, so
   * someone sent a forwarded link can see whose it is and refuse.
   */
  signInUrl(userKey: string, options?: SignInUrlOptions): Promise<string>;
  /** Their token, renewed when it is close to expiring. Throws SignInRequiredError when they have to sign in. */
  token(userKey: string): Promise<string>;
  /** Who they signed in as, or null. */
  get(userKey: string): Promise<SignedInUser | null>;
  /**
   * Forgets their token, then revokes it on GitHub. The token is forgotten
   * either way. `revoked` is false when GitHub didn't confirm the revocation,
   * and `error` says why: the token then stays valid on GitHub until it
   * expires, so tell the person, or revoke it from GitHub's settings.
   */
  signOut(userKey: string): Promise<SignOutResult>;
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
  /** User sign-in. Every call throws unless `userSignIn` is on. */
  users: GitHubAppUsers;
}

/** Where GitHub sends a person back after they sign in, under `basePath`. */
const USER_CALLBACK = '/user/callback';
/** Where the confirm page posts, under `basePath`. */
const USER_CONFIRM = '/user/confirm';

/** Compares two secrets in constant time. */
function sameSecret(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Tokens are renewed this long before they expire. */
const REFRESH_MARGIN_MS = 5 * 60 * 1000;

/** A public URL resolved to an origin not in `allowedOrigins`. */
export class UntrustedOriginError extends Error {
  constructor(readonly origin: string) {
    super(`${origin} is not one of this agent's allowed origins`);
    this.name = 'UntrustedOriginError';
  }
}

/** The allowed origins, normalized. A function publicUrl must come with them. */
function allowedOriginsOf(opts: GitHubAppOptions): Set<string> {
  const list = opts.allowedOrigins ?? (typeof opts.publicUrl === 'string' ? [opts.publicUrl] : []);
  if (list.length === 0) {
    throw new Error('createGitHubApp needs allowedOrigins when publicUrl is a function of the request');
  }
  const out = new Set<string>();
  for (const entry of list) {
    let url: URL;
    try {
      url = new URL(entry);
    } catch {
      throw new Error(`allowedOrigins: ${JSON.stringify(entry)} is not a URL`);
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw new Error(`allowedOrigins: ${url.origin} must be http or https`);
    }
    out.add(url.origin);
  }
  return out;
}

export class NotReadyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NotReadyError';
  }
}

/** The person has not signed in, or their sign-in can no longer be renewed. Send them `users.signInUrl()`. */
export class SignInRequiredError extends Error {
  constructor(readonly userKey: string) {
    super('this person needs to sign in to GitHub');
    this.name = 'SignInRequiredError';
  }
}

/** Where unused sign-in links are kept in the secret store. */
const SIGN_INS_KEY = 'sign-ins';

/** A sign-in link lasts this long. */
const SIGN_IN_TTL_MS = 10 * 60 * 1000;

/** What is kept for a person who signed in. */
interface StoredUser extends UserTokenGrant, GitHubUser {}

const userStoreKey = (userKey: string) => `user:${userKey}`;

function checkUserKey(userKey: string): void {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting control characters is the point
  if (typeof userKey !== 'string' || !userKey || userKey.length > 256 || /[\u0000-\u001f]/.test(userKey)) {
    throw new Error('a user key must be 1 to 256 printable characters');
  }
}

export function createGitHubApp(opts: GitHubAppOptions): GitHubApp {
  if (!opts.credentials && !opts.manifest) {
    throw new Error('createGitHubApp needs either credentials or a manifest');
  }
  const allowed = allowedOriginsOf(opts);
  const ownerType = opts.ownerType ?? 'organization';
  const basePath = (opts.basePath ?? '/github-app').replace(/\/+$/, '');
  const webUrl = (opts.webUrl ?? 'https://github.com').replace(/\/+$/, '');
  const ep: Endpoints = {
    apiUrl: (opts.apiUrl ?? 'https://api.github.com').replace(/\/+$/, ''),
    webUrl,
    fetch: opts.fetch ?? fetch,
  };
  const now = opts.now ?? Date.now;
  const secrets = opts.store ?? memorySecretStore();
  const store = stateStore(secrets);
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

  /**
   * Runs `fn` after every earlier call has finished. Everything that reads and
   * then writes stored state goes through here, so two requests can't each
   * load the same state and have the later save drop the earlier one. It
   * serializes within this process; a store shared by several processes needs
   * its own locking.
   */
  let queue: Promise<unknown> = Promise.resolve();
  function serialize<T>(fn: () => Promise<T>): Promise<T> {
    const run = queue.then(fn, fn);
    queue = run.catch(() => undefined);
    return run;
  }

  /** Applies `fn` to the stored state and saves the result, unless `fn` returns it unchanged. */
  const update = (fn: (state: StoredState) => StoredState) =>
    serialize(async () => {
      const state = await store.load();
      const next = fn(state);
      if (next !== state) await store.save(next);
      return next;
    });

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
    await update((s) => ({ ...s, installationId: found.id }));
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
        await update((s) => (s.installationId === id ? { ...s, installationId: undefined } : s));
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
        const jwt = jwtFor(c);
        let inst: Awaited<ReturnType<typeof getInstallation>>;
        try {
          inst = await getInstallation(ep, jwt, id);
        } catch (err) {
          // A remembered installation GitHub no longer has was removed: forget
          // it, as mint() does, so the status says to install it again.
          if (err instanceof GitHubAppError && err.status === 404 && !provided?.installationId) {
            await update((s) => (s.installationId === id ? { ...s, installationId: undefined } : s));
            out.installationId = undefined;
            out.error = `the GitHub App is no longer installed on ${opts.owner}`;
            return out;
          }
          throw err;
        }
        // Ready only once GitHub confirms the installation, not just because an ID is known.
        out.ready = true;
        const app = await getApp(ep, jwt);
        const granted = inst.permissions ?? {};
        const wanted = { metadata: 'read', ...(opts.manifest?.permissions ?? {}) };
        out.permissions = {
          granted,
          requested: app.permissions ?? {},
          missing: opts.manifest ? missingPermissions(wanted, granted) : {},
        };
      }
    } catch (err) {
      out.error = err instanceof Error ? err.message : String(err);
    }
    return out;
  }

  async function stateSecret(): Promise<string> {
    const state = await update((s) => (s.stateSecret ? s : { ...s, stateSecret: newStateSecret() }));
    return state.stateSecret as string;
  }

  /** The public URL for `req`, checked against the allowed origins. Throws UntrustedOriginError. */
  const publicUrl = (req: Request) =>
    trusted(typeof opts.publicUrl === 'function' ? opts.publicUrl(req) : opts.publicUrl);

  function trusted(url: string): string {
    const base = url.replace(/\/+$/, '');
    let origin: string;
    try {
      origin = new URL(base).origin;
    } catch {
      throw new UntrustedOriginError(base);
    }
    if (!allowed.has(origin)) throw new UntrustedOriginError(origin);
    return base;
  }

  const redirect = (to: string) => new Response(null, { status: 303, headers: { Location: to } });
  const html = (p: Page, status = 200) =>
    new Response(page(p), {
      status,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        // Not no-referrer: under it a browser sends `Origin: null` on a form
        // POST, even to the same site, and the create button's origin check
        // would refuse it. same-origin still sends GitHub no referrer.
        'Referrer-Policy': 'same-origin',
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
      callbackUrl: opts.userSignIn ? `${base}${basePath}${USER_CALLBACK}` : undefined,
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
    // A fresh secret so the state that brought this callback can't be used again.
    await update((s) => ({ ...s, app, installationId: undefined, stateSecret: newStateSecret() }));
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
        if (!provided?.installationId) await update((s) => ({ ...s, installationId: id }));
        cached = null;
      } catch (err) {
        return html({ kind: 'error', message: err instanceof Error ? err.message : String(err) }, 502);
      }
    }
    return redirect(`${publicUrl(req)}${basePath}`);
  }

  // ---- User sign-in --------------------------------------------------------

  /** Renewals in flight per person: GitHub retires a refresh token once it is used. */
  const renewing = new Map<string, Promise<string>>();

  async function oauthClient(): Promise<{ clientId: string; clientSecret: string }> {
    if (!opts.userSignIn) throw new Error('user sign-in is off: pass userSignIn: true');
    if (provided) {
      if (!provided.clientId || !provided.clientSecret) {
        throw new Error('user sign-in needs the app\'s clientId and clientSecret in credentials');
      }
      return { clientId: provided.clientId, clientSecret: provided.clientSecret };
    }
    const app = (await store.load()).app;
    if (!app) throw new NotReadyError(`no GitHub App yet: open ${basePath} to create one`);
    if (!app.clientId || !app.clientSecret) {
      throw new Error('the GitHub App has no OAuth client ID and secret, so people cannot sign in through it');
    }
    return { clientId: app.clientId, clientSecret: app.clientSecret };
  }

  async function loadUser(userKey: string): Promise<StoredUser | null> {
    const raw = await secrets.get(userStoreKey(userKey));
    return raw ? (JSON.parse(raw) as StoredUser) : null;
  }

  const saveUser = (userKey: string, user: StoredUser) => secrets.set(userStoreKey(userKey), JSON.stringify(user));

  /**
   * Sign-in links not yet used, by their state's nonce: whose they are and when
   * they expire. The key stays here rather than in the state GitHub carries, so
   * it never shows in a URL. A link is taken out when used, so it works once,
   * across restarts too.
   */
  interface PendingSignIn {
    /** The caller's key for the person, and the label shown on the confirm page. */
    k: string;
    label?: string;
    e: number;
    /** After GitHub sign-in: the grant waiting for confirmation, and the confirm page's token. */
    grant?: StoredUser;
    c?: string;
  }
  type PendingSignIns = Record<string, PendingSignIn>;
  async function editSignIns<T>(fn: (pending: PendingSignIns) => T): Promise<T> {
    return serialize(async () => {
      const raw = await secrets.get(SIGN_INS_KEY);
      const pending = (raw ? JSON.parse(raw) : {}) as PendingSignIns;
      const before = JSON.stringify(pending);
      for (const [n, { e }] of Object.entries(pending)) if (e < now()) delete pending[n];
      const out = fn(pending);
      const after = JSON.stringify(pending);
      if (after !== before) {
        if (after === '{}') await secrets.delete(SIGN_INS_KEY);
        else await secrets.set(SIGN_INS_KEY, after);
      }
      return out;
    });
  }

  async function signInUrl(userKey: string, options: SignInUrlOptions = {}): Promise<string> {
    checkUserKey(userKey);
    const label = options.label?.replace(/[\r\n]+/g, ' ').trim().slice(0, 200) || undefined;
    const client = await oauthClient();
    const given = options.publicUrl ?? (typeof opts.publicUrl === 'string' ? opts.publicUrl : '');
    if (!given) throw new Error('signInUrl needs the public URL, since publicUrl is a function of the request');
    const root = trusted(given);
    const secret = await stateSecret();
    const state = signState(secret, now(), { p: 'user' }, SIGN_IN_TTL_MS);
    const claims = readState(secret, state, now()) as StatePayload;
    await editSignIns((pending) => {
      pending[claims.n] = { k: userKey, e: claims.e, ...(label ? { label } : {}) };
    });
    const url = new URL(`${webUrl}/login/oauth/authorize`);
    url.searchParams.set('client_id', client.clientId);
    url.searchParams.set('redirect_uri', `${root}${basePath}${USER_CALLBACK}`);
    url.searchParams.set('state', state);
    // Ask which account, so a browser signed in as someone else doesn't pick for them.
    url.searchParams.set('prompt', 'select_account');
    return url.toString();
  }

  const signInFail = (message: string, status = 400) => html({ kind: 'sign-in-error', message }, status);

  /**
   * GitHub's redirect after sign-in. It trades the code for a token and asks
   * whoever is in the browser to confirm linking that GitHub account to the
   * link's label. Nothing is saved until they do.
   */
  async function userCallback(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const fail = signInFail;
    const secret = (await store.load()).stateSecret;
    const claims = secret ? readState(secret, url.searchParams.get('state'), now()) : null;
    if (!claims || claims.p !== 'user') {
      return fail('This sign-in link is not valid or has expired. Ask for a new one.');
    }
    // Claim the link: one that already has a grant waiting has been used.
    const entry = await editSignIns((pending) => {
      const found = pending[claims.n];
      if (!found || found.grant) return null;
      if (url.searchParams.get('error') || !url.searchParams.get('code')) delete pending[claims.n];
      return found;
    });
    if (!entry) return fail('This sign-in link was already used. Ask for a new one.');
    if (url.searchParams.get('error')) return fail('Sign-in was cancelled. Ask for a new link to try again.');
    const code = url.searchParams.get('code') as string;

    let client: { clientId: string; clientSecret: string };
    let held: StoredUser;
    try {
      client = await oauthClient();
      const grant = await exchangeUserCode(ep, client, code, `${publicUrl(req)}${basePath}${USER_CALLBACK}`, now());
      held = { ...grant, ...(await getAuthenticatedUser(ep, grant.token)) };
    } catch (err) {
      await editSignIns((pending) => {
        delete pending[claims.n];
      });
      return fail(err instanceof Error ? err.message : String(err), 502);
    }
    const confirmToken = randomBytes(24).toString('base64url');
    const kept = await editSignIns((pending) => {
      const current = pending[claims.n];
      if (!current || current.grant) return false;
      pending[claims.n] = { ...current, grant: held, c: confirmToken, e: now() + SIGN_IN_TTL_MS };
      return true;
    });
    if (!kept) {
      await revokeUserToken(ep, client, held.token).catch(() => undefined);
      return fail('This sign-in link was already used. Ask for a new one.');
    }
    return html({
      kind: 'confirm-sign-in',
      login: held.login,
      label: entry.label,
      action: `${basePath}${USER_CONFIRM}`,
      nonce: claims.n,
      token: confirmToken,
    });
  }

  /** The confirm page's answer: link the GitHub account, or don't. */
  async function userConfirm(req: Request): Promise<Response> {
    if (!sameOrigin(req)) return signInFail('Confirm the sign-in from its own page.', 403);
    let form: FormData;
    try {
      form = await req.formData();
    } catch {
      return signInFail('This confirmation is not valid. Ask for a new link.');
    }
    const nonce = String(form.get('n') ?? '');
    const token = String(form.get('c') ?? '');
    const confirmed = form.get('decision') === 'link';
    const entry = await editSignIns((pending) => {
      const found = pending[nonce];
      if (!found?.grant || !found.c || !sameSecret(found.c, token)) return null;
      delete pending[nonce];
      return found;
    });
    if (!entry?.grant) return signInFail('This confirmation is not valid or has expired. Ask for a new link.');
    const client = await oauthClient();
    const held = entry.grant;
    if (!confirmed) {
      await revokeUserToken(ep, client, held.token).catch(() => undefined);
      return html({ kind: 'sign-in-cancelled' });
    }
    const userKey = entry.k;
    const previous = await serialize(async () => {
      const before = await loadUser(userKey);
      await saveUser(userKey, held);
      return before;
    });
    if (previous && previous.token !== held.token) {
      await revokeUserToken(ep, client, previous.token).catch(() => undefined);
    }
    // The sign-in is saved whatever the hook does, so its failure isn't shown as one.
    try {
      await opts.onUserSignIn?.(userKey, { login: held.login, id: held.id });
    } catch {
      // The hook handles and reports its own errors.
    }
    return html({ kind: 'signed-in', login: held.login, label: entry.label });
  }

  /** Forgets `userKey`'s sign-in, but only if it is still `seen`: a newer one is kept. */
  const forgetIfUnchanged = (userKey: string, seen: StoredUser) =>
    serialize(async () => {
      const current = await loadUser(userKey);
      if (current && current.token === seen.token) await secrets.delete(userStoreKey(userKey));
      return current && current.token !== seen.token ? current : null;
    });

  async function renew(userKey: string, user: StoredUser): Promise<string> {
    const client = await oauthClient();
    let grant: UserTokenGrant;
    try {
      grant = await refreshUserToken(ep, client, user.refreshToken as string, now());
    } catch (err) {
      // The refresh token expired, was revoked, or was already used: they sign in again.
      if (err instanceof GitHubAppError && err.code === 'bad_refresh_token') {
        // A sign-in that landed during the refresh is theirs now: keep it.
        const newer = await forgetIfUnchanged(userKey, user);
        if (newer) return newer.token;
        throw new SignInRequiredError(userKey);
      }
      throw err;
    }
    // Save only over the sign-in this renewal started from. If they signed out,
    // or signed in again, while GitHub answered, that wins, and the grant just
    // made is revoked rather than left live.
    const outcome = await serialize(async () => {
      const current = await loadUser(userKey);
      if (!current || current.token !== user.token) return { current, saved: false };
      await saveUser(userKey, { ...current, ...grant });
      return { current, saved: true };
    });
    if (outcome.saved) return grant.token;
    await revokeUserToken(ep, client, grant.token).catch(() => undefined);
    if (!outcome.current) throw new SignInRequiredError(userKey);
    return outcome.current.token;
  }

  async function userToken(userKey: string): Promise<string> {
    checkUserKey(userKey);
    await oauthClient();
    const user = await loadUser(userKey);
    if (!user) throw new SignInRequiredError(userKey);
    if (!user.expiresAt || user.expiresAt - REFRESH_MARGIN_MS > now()) return user.token;
    if (!user.refreshToken || (user.refreshExpiresAt && user.refreshExpiresAt <= now())) {
      const newer = await forgetIfUnchanged(userKey, user);
      if (newer) return newer.token;
      throw new SignInRequiredError(userKey);
    }
    let pending = renewing.get(userKey);
    if (!pending) {
      pending = renew(userKey, user).finally(() => renewing.delete(userKey));
      renewing.set(userKey, pending);
    }
    return pending;
  }

  async function getUser(userKey: string): Promise<SignedInUser | null> {
    checkUserKey(userKey);
    await oauthClient();
    const user = await loadUser(userKey);
    return user ? { login: user.login, id: user.id, expiresAt: user.expiresAt } : null;
  }

  async function signOut(userKey: string): Promise<SignOutResult> {
    checkUserKey(userKey);
    const client = await oauthClient();
    // Forget first: a sign-out holds even if GitHub can't be reached.
    const user = await serialize(async () => {
      const current = await loadUser(userKey);
      if (current) await secrets.delete(userStoreKey(userKey));
      return current;
    });
    if (!user) return { signedOut: false, revoked: true };
    try {
      await revokeUserToken(ep, client, user.token);
      return { signedOut: true, revoked: true };
    } catch (err) {
      return { signedOut: true, revoked: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  async function handle(req: Request): Promise<Response | null> {
    const { pathname } = new URL(req.url);
    if (pathname !== basePath && !pathname.startsWith(`${basePath}/`)) return null;
    const route = pathname.slice(basePath.length).replace(/\/+$/, '') || '/';
    const known =
      (route === '/' && req.method === 'GET') ||
      (route === '/create' && req.method === 'POST' && !provided) ||
      (route === '/callback' && req.method === 'GET' && !provided) ||
      (route === '/installed' && req.method === 'GET') ||
      (route === USER_CALLBACK && req.method === 'GET' && !!opts.userSignIn) ||
      (route === USER_CONFIRM && req.method === 'POST' && !!opts.userSignIn);
    if (!known) return html({ kind: 'error', message: 'Not found.' }, 404);
    // Refuse before anything is built on a public URL this agent doesn't serve.
    try {
      publicUrl(req);
    } catch (err) {
      if (err instanceof UntrustedOriginError) {
        return html({ kind: 'error', message: 'This agent is not served at this address.' }, 400);
      }
      throw err;
    }
    // Anyone sent a sign-in link may finish it: the signed, single-use state is
    // the check, and setup's `authorize` (often admins only) doesn't apply.
    if (route === USER_CALLBACK) return userCallback(req);
    if (route === USER_CONFIRM) return userConfirm(req);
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
    users: { signInUrl, token: userToken, get: getUser, signOut },
  };
}

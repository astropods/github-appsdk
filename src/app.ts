/**
 * An agent running as a GitHub App. Either the app's credentials are passed in
 * (an app made once and reused, so a redeploy never makes another), or a
 * person creates it from the setup page through GitHub's manifest flow and the
 * credentials go to the store. Either way the app is installed by an owner of
 * the account, by hand, and `token()` then mints installation tokens.
 */

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  type Endpoints,
  GitHubAppError,
  type GitHubUser,
  type InstallationToken,
  type Permissions,
  type UserTokenGrant,
  convertManifestCode,
  createInstallationToken,
  type InstallationTokenOptions,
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
import { CONFIRM_DECISIONS, CONFIRM_FIELDS, type Page, contentSecurityPolicy, page } from './pages.js';
import { type SecretStore, memorySecretStore } from './secrets.js';
import { STATE_TTL_MS, type StatePayload, newStateSecret, readState, signState, verifyState } from './state.js';
import { type StoredState, stateStore } from './store.js';

/**
 * An app made beforehand, passed in as configuration. Everything else about it
 * (its app ID, its slug, its installation on `owner`) is looked up once.
 */
export interface ProvidedCredentials {
  /**
   * The app's client ID, e.g. `Iv23li...`, from its settings page. It signs the
   * app's JWT, as GitHub recommends, and identifies it for user sign-in.
   */
  clientId: string;
  /** The app's PEM private key. Literal `\n` escapes are accepted. */
  privateKey: string;
  /** The app's client secret. Needed only for user sign-in; GitHub shows it once, on the settings page. */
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
   * The public URL a browser reaches this agent at, e.g. `https://agent.example`,
   * from configuration. Every link the SDK hands GitHub is built on it,
   * including where GitHub sends the one-time code that hands over a new app's
   * private key, so it is never taken from a request: a client sets the Host
   * and X-Forwarded-* headers.
   */
  publicUrl: string;
  /** Who may use the setup page. The SDK refuses every setup request this rejects. */
  authorize: (req: Request) => boolean | Promise<boolean>;
  /** Path the setup page is served under. Default `/github-app`. */
  basePath?: string;
  /**
   * Let people sign in to GitHub through the app, so it can act as them with
   * `users.token()`. Off by default. A created app gets the sign-in callback
   * registered; a provided app needs it added on its settings page, and its
   * `clientSecret` passed in with its credentials.
   */
  userSignIn?: boolean;
  /**
   * Called after a person signs in, e.g. to tell them in chat. The sign-in is
   * already saved, so an error it throws is ignored rather than shown to them
   * as a failed sign-in: handle and report your own errors.
   */
  onUserSignIn?: (userKey: string, user: GitHubUser) => void | Promise<void>;
  /**
   * Renders a page in your own layout instead of the SDK's, for example to
   * match the rest of your site. Gets the page, the status it is sent with,
   * and a `PageContext`: the request it answers, and whether that request
   * passed `authorize`, so admin-only parts of your layout can be left off
   * the pages anyone may see. Return its full HTML, or undefined to keep the
   * SDK's page. The SDK still
   * sends every header, the Content-Security-Policy among them, so a page may
   * run no script at all, load nothing, and post only to this agent or to
   * GitHub. Escape every value you take from `page` (`escapeHtml` does it as
   * the SDK does): none of it is escaped for you. Keep each form's `method`,
   * `action` and field names: the `redirect-form` form posts a hidden
   * `MANIFEST_FIELD` input holding `page.manifest`, and needs a visible submit
   * button, since no script can send it; the `confirm-sign-in` form
   * posts `CONFIRM_FIELDS.nonce` and `CONFIRM_FIELDS.token` holding
   * `page.nonce` and `page.token`, and a `CONFIRM_FIELDS.decision` of
   * `CONFIRM_DECISIONS.link` or `CONFIRM_DECISIONS.cancel`. It must return
   * synchronously. If it throws, or returns anything but a string or
   * undefined, the SDK logs the error and sends its own page, with the same
   * status.
   */
  renderPage?: (page: Page, status: number, context: PageContext) => string | undefined;
  /** Default https://api.github.com. */
  apiUrl?: string;
  /** Default https://github.com. */
  webUrl?: string;
  fetch?: typeof fetch;
  now?: () => number;
}

/** What `renderPage` is told about the request a page answers. */
export interface PageContext {
  /**
   * The request the page answers. On the sign-in confirm route the SDK has
   * already read its body, so use only the URL and headers.
   */
  request: Request;
  /**
   * True only when `authorize` passed this request. False on a 404, on the
   * page that refuses a request `authorize` rejected, and on the sign-in
   * pages, which anyone sent a sign-in link may reach.
   */
  authorized: boolean;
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
   * Who the link is for, shown on the confirm page so someone sent a
   * forwarded link can see whose it is. Never put in the URL. Build it from
   * an ID that is unique and can't be changed, plus where it's from, e.g.
   * `Slack user U012AB3CD (@alice) in acme.slack.com`. A display name alone
   * can be copied: anyone can rename themselves "alice". Control, invisible
   * and bidi characters are removed, so a label shows as what it is.
   */
  label?: string;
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
  /**
   * An installation token for the owner, cached until about five minutes before
   * it expires. `repositories` limits it to those repositories, each scope
   * cached on its own.
   */
  token(options?: InstallationTokenOptions): Promise<string>;
  /** The token with its expiry, for handing to another process. */
  installationToken(options?: InstallationTokenOptions): Promise<InstallationToken>;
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

/**
 * A label as the confirm page may show it: NFKC-normalized, with control,
 * format (invisible, bidi override) and line/paragraph separator characters
 * removed, whitespace collapsed, and at most 200 characters.
 */
export function cleanLabel(label: string | undefined): string | undefined {
  if (!label) return undefined;
  const clean = label
    .normalize('NFKC')
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return [...clean].slice(0, 200).join('') || undefined;
}

/** Compares two secrets in constant time. */
function sameSecret(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Tokens are renewed this long before they expire. */
const REFRESH_MARGIN_MS = 5 * 60 * 1000;

/**
 * The base path without a trailing slash. It must start with a slash and name
 * a path: '/' would make `handle()` claim every route, and one without a
 * leading slash would never match.
 */
function checkBasePath(basePath: string): string {
  const trimmed = basePath.replace(/\/+$/, '');
  if (!/^(\/[A-Za-z0-9._~-]+)+$/.test(trimmed)) {
    throw new Error(`basePath ${JSON.stringify(basePath)} must be a path such as /github-app, not / or a relative path`);
  }
  return trimmed;
}

/** The public URL without a trailing slash, after checking it is an http(s) URL with no query. */
function checkPublicUrl(url: unknown): string {
  if (typeof url !== 'string') {
    throw new Error('createGitHubApp needs publicUrl as a string from configuration, e.g. https://agent.example');
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`publicUrl ${JSON.stringify(url)} is not a URL`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') throw new Error('publicUrl must be http or https');
  if (parsed.search || parsed.hash) throw new Error('publicUrl must not have a query or fragment');
  return url.replace(/\/+$/, '');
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

/** Where setups started and not yet called back are kept in the secret store. */
const SETUPS_KEY = 'setups';
/** The cookie that ties a setup to the browser that started it. */
const SETUP_COOKIE = 'github_app_setup';

const hashOf = (value: string) => createHash('sha256').update(value).digest('base64url');

function cookieValue(req: Request, name: string): string | undefined {
  for (const part of (req.headers.get('cookie') ?? '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return undefined;
}

/** Sign-in links waiting to be used, across everyone. Each costs a little on every store write. */
const MAX_PENDING_SIGN_INS = 500;
/** The confirm page's form is three short fields. */
const MAX_CONFIRM_BYTES = 1024;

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
  /** The configured public URL, the only base for links handed to GitHub. Never read from a request. */
  const base = checkPublicUrl(opts.publicUrl);
  const ownerType = opts.ownerType ?? 'organization';
  const basePath = checkBasePath(opts.basePath ?? '/github-app');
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

  const tokens = new Map<string, { cached?: InstallationToken; minting?: Promise<InstallationToken> }>();
  interface Creds {
    /** What signs the app's JWT: the client ID, or the app ID for an app stored without one. */
    issuer: string;
    appId?: string;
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
    if (provided) return { issuer: provided.clientId, privateKey: provided.privateKey, source: 'provided' };
    const app = (state ?? (await store.load())).app;
    return app ? { ...app, issuer: app.clientId ?? app.appId, source: 'created' } : null;
  }

  const jwtFor = (c: Creds) => appJwt(c.issuer, c.privateKey, Math.floor(now() / 1000));

  /** The installation on the owner: remembered, or looked up and remembered. */
  async function installationId(c: Creds, state: StoredState): Promise<number | null> {
    if (state.installationId) return state.installationId;
    const found = await findInstallation(ep, jwtFor(c), opts.owner);
    if (!found) return null;
    await update((s) => ({ ...s, installationId: found.id }));
    return found.id;
  }

  /** Repository names, de-duplicated without regard to case, and the cache key for their scope. */
  function scope(options: InstallationTokenOptions = {}): { repositories?: string[]; key: string } {
    const names = new Map<string, string>();
    for (const name of options.repositories ?? []) {
      if (!/^[A-Za-z0-9._-]+$/.test(name)) {
        throw new TypeError(`"${name}" is not a repository name: pass the name alone, without its owner`);
      }
      names.set(name.toLowerCase(), name);
    }
    const keys = [...names.keys()].sort();
    if (options.repositories === undefined) return { key: '' };
    if (!keys.length) throw new TypeError('repositories is empty: name at least one, or leave it out for the whole installation');
    return { repositories: keys.map((k) => names.get(k)!), key: keys.join(',') };
  }

  async function mint(options: InstallationTokenOptions): Promise<InstallationToken> {
    const state = await store.load();
    const c = await creds(state);
    if (!c) throw new NotReadyError(`no GitHub App yet: open ${basePath} to create one`);
    const id = await installationId(c, state);
    if (!id) {
      throw new NotReadyError(`the GitHub App is not installed on ${opts.owner}: open ${basePath} to install it`);
    }
    try {
      return await createInstallationToken(ep, jwtFor(c), id, options);
    } catch (err) {
      // A remembered installation that GitHub no longer knows was removed:
      // forget it, so the next call looks again instead of failing forever.
      if (err instanceof GitHubAppError && err.status === 404) {
        await update((s) => (s.installationId === id ? { ...s, installationId: undefined } : s));
      }
      throw err;
    }
  }

  async function installationToken(options?: InstallationTokenOptions): Promise<InstallationToken> {
    const { repositories, key } = scope(options);
    let entry = tokens.get(key);
    if (entry?.cached) {
      if (entry.cached.expiresAt - REFRESH_MARGIN_MS > now()) return entry.cached;
      entry.cached = undefined;
    }
    if (entry?.minting) return entry.minting;
    if (!entry) {
      entry = {};
      tokens.set(key, entry);
    }
    const current = entry;
    // `tokens.get(key) === current` stops a mint that a clear overtook from refilling the cache.
    const minting = mint({ repositories })
      .then(
        (t) => {
          if (tokens.get(key) === current) current.cached = t;
          return t;
        },
        (err: unknown) => {
          if (tokens.get(key) === current && !current.cached) tokens.delete(key);
          throw err;
        },
      )
      .finally(() => {
        if (current.minting === minting) current.minting = undefined;
      });
    current.minting = minting;
    return minting;
  }

  async function status(): Promise<AppStatus> {
    const state = await store.load();
    const c = await creds(state);
    if (!c) return { source: 'none', ready: false };
    const out: AppStatus = { source: c.source, appId: c.appId, ready: false };
    try {
      // One GET /app, read fresh each time: it gives a provided app's ID and
      // slug, and the permissions the app asks for, which change when it's
      // edited. Spotting that drift is the point of status().
      const app = await getApp(ep, jwtFor(c));
      out.appId = c.appId ?? String(app.id);
      out.slug = c.slug ?? app.slug;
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
          if (err instanceof GitHubAppError && err.status === 404) {
            await update((s) => (s.installationId === id ? { ...s, installationId: undefined } : s));
            out.installationId = undefined;
            out.error = `the GitHub App is no longer installed on ${opts.owner}`;
            return out;
          }
          throw err;
        }
        // Ready only once GitHub confirms the installation, not just because an ID is known.
        out.ready = true;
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


  const redirect = (to: string) => new Response(null, { status: 303, headers: { Location: to } });
  const csp = contentSecurityPolicy(webUrl);
  /**
   * The host's page, or the SDK's when there is no renderer, it returns
   * undefined, or it throws or returns anything but a string (a promise from
   * an async renderer, say). A failure must not turn a sign-in that already
   * succeeded, or a grant already stored, into a 500.
   */
  function render(p: Page, status: number, context: PageContext): string {
    if (!opts.renderPage) return page(p);
    try {
      const out: unknown = opts.renderPage(p, status, context);
      if (out === undefined || out === null) return page(p);
      if (typeof out !== 'string') throw new TypeError(`renderPage returned ${typeof out}, not a string`);
      return out;
    } catch (err) {
      console.error(`github-appsdk: renderPage failed on the ${p.kind} page; serving the SDK's page instead.`, err);
      return page(p);
    }
  }
  const html = (p: Page, context: PageContext, status = 200) =>
    new Response(render(p, status, context), {
      status,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': csp,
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
      return new URL(origin).origin === new URL(base).origin;
    } catch {
      return false;
    }
  }

  /** Setup routes run only after `authorize` passed. */
  const setupContext = (req: Request): PageContext => ({ request: req, authorized: true });

  async function home(req: Request): Promise<Response> {
    const s = await status();
    return html(
      { kind: 'status', status: s, owner: opts.owner, createPath: `${basePath}/create`, publicUrl: base },
      setupContext(req),
    );
  }

  /**
   * A record of entries by nonce, each with an expiry `e`, kept in the secret
   * store under `key`. Expired entries are dropped on every edit, and `fn`
   * runs under the store lock, so a read and its write can't interleave.
   */
  function editPending<E extends { e: number }, T>(
    key: string,
    fn: (pending: Record<string, E>) => T,
    onExpired?: (entry: E) => void,
  ): Promise<T> {
    return serialize(async () => {
      const raw = await secrets.get(key);
      const pending = (raw ? JSON.parse(raw) : {}) as Record<string, E>;
      const before = JSON.stringify(pending);
      for (const [n, entry] of Object.entries(pending)) {
        if (entry.e >= now()) continue;
        delete pending[n];
        onExpired?.(entry);
      }
      const out = fn(pending);
      const after = JSON.stringify(pending);
      if (after !== before) {
        if (after === '{}') await secrets.delete(key);
        else await secrets.set(key, after);
      }
      return out;
    });
  }

  /**
   * Setups started and not yet called back, by their state's nonce, each with
   * a hash of the cookie set on the browser that started it. A state works
   * once, and only in that browser.
   */
  type PendingSetups = Record<string, { e: number; b: string }>;
  const editSetups = <T>(fn: (pending: PendingSetups) => T) => editPending(SETUPS_KEY, fn);

  const secure = new URL(base).protocol === 'https:';
  const setupCookie = (value: string, maxAge: number) =>
    `${SETUP_COOKIE}=${value}; HttpOnly; SameSite=Lax; Path=${basePath || '/'}; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;

  async function create(req: Request): Promise<Response> {
    const ctx = setupContext(req);
    if (!sameOrigin(req)) return html({ kind: 'error', message: 'Setup has to start from this page.' }, ctx, 403);
    if (await creds()) {
      return html({ kind: 'error', message: 'A GitHub App is already set up. Remove it before creating another.' }, ctx, 409);
    }
    const manifest = buildManifest(opts.manifest as ManifestOptions, {
      homeUrl: base,
      redirectUrl: `${base}${basePath}/callback`,
      setupUrl: `${base}${basePath}/installed`,
      callbackUrl: opts.userSignIn ? `${base}${basePath}${USER_CALLBACK}` : undefined,
    });
    const secret = await stateSecret();
    const state = signState(secret, now());
    const claims = readState(secret, state, now()) as StatePayload;
    // Tie the state to this browser: GitHub's redirect back is a top-level
    // GET, which carries a SameSite=Lax cookie.
    const browser = randomBytes(24).toString('base64url');
    await editSetups((pending) => {
      pending[claims.n] = { e: claims.e, b: hashOf(browser) };
    });
    const res = html(
      {
        kind: 'redirect-form',
        action: manifestPostUrl(webUrl, opts.owner, ownerType, state),
        manifest: JSON.stringify(manifest),
      },
      ctx,
    );
    res.headers.append('Set-Cookie', setupCookie(browser, Math.floor(STATE_TTL_MS / 1000)));
    return res;
  }

  async function callback(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const fail = (message: string, status = 400) => {
      const res = html({ kind: 'error', message }, setupContext(req), status);
      res.headers.append('Set-Cookie', setupCookie('', 0));
      return res;
    };
    const secret = (await store.load()).stateSecret;
    const state = url.searchParams.get('state');
    const claims = secret && verifyState(secret, state, now()) ? readState(secret, state, now()) : null;
    if (!claims) return fail('This setup link is not valid or has expired. Start again.');
    // Spend the state now, whatever happens next, and only in the browser that started it.
    const browser = cookieValue(req, SETUP_COOKIE);
    const started = await editSetups((pending) => {
      const entry = pending[claims.n];
      delete pending[claims.n];
      return entry;
    });
    if (!started) return fail('This setup link was already used or has expired. Start again.');
    if (!browser || !sameSecret(started.b, hashOf(browser))) {
      return fail('Finish setup in the browser that started it. Start again.');
    }
    const code = url.searchParams.get('code');
    if (!code) return fail('GitHub sent no code. Start again.');
    if (await creds()) return redirect(`${base}${basePath}`);
    let app: Awaited<ReturnType<typeof convertManifestCode>>;
    try {
      app = await convertManifestCode(ep, code);
    } catch (err) {
      return fail(err instanceof Error ? err.message : String(err), 502);
    }
    // Only an app owned by the configured owner is adopted, so a code for an
    // app someone else made can't hand this deployment their app and key.
    if (app.owner?.toLowerCase() !== opts.owner.toLowerCase()) {
      return fail(`That app belongs to ${app.owner ?? 'another account'}, not ${opts.owner}. Create it on ${opts.owner}.`);
    }
    app.privateKey = normalizePrivateKey(app.privateKey);
    // Keep the first app if two setups finished at once, so neither overwrites the other.
    const saved = await update((s) => (s.app ? s : { ...s, app, installationId: undefined }));
    if (saved.app?.appId !== app.appId) {
      return fail(`Another app, ${saved.app?.slug}, was set up at the same time. Delete ${app.slug} on GitHub.`, 409);
    }
    tokens.clear();
    const res = redirect(installUrl(webUrl, app.slug));
    res.headers.append('Set-Cookie', setupCookie('', 0));
    return res;
  }

  async function installed(req: Request): Promise<Response> {
    const raw = new URL(req.url).searchParams.get('installation_id');
    const id = raw && /^\d+$/.test(raw) ? Number(raw) : null;
    const c = await creds();
    const ctx = setupContext(req);
    if (id && c) {
      // Only an installation of this app, on the configured owner, is kept.
      try {
        const inst = await getInstallation(ep, jwtFor(c), id);
        if (inst.account?.login.toLowerCase() !== opts.owner.toLowerCase()) {
          return html(
            { kind: 'error', message: `The app was installed on ${inst.account?.login ?? 'another account'}, not ${opts.owner}. Install it on ${opts.owner}.` },
            ctx,
            400,
          );
        }
        await update((s) => ({ ...s, installationId: id }));
        tokens.clear();
      } catch (err) {
        return html({ kind: 'error', message: err instanceof Error ? err.message : String(err) }, ctx, 502);
      }
    }
    return redirect(`${base}${basePath}`);
  }

  // ---- User sign-in --------------------------------------------------------

  /** Renewals in flight per person: GitHub retires a refresh token once it is used. */
  const renewing = new Map<string, Promise<string>>();

  async function oauthClient(): Promise<{ clientId: string; clientSecret: string }> {
    if (!opts.userSignIn) throw new Error('user sign-in is off: pass userSignIn: true');
    if (provided) {
      if (!provided.clientSecret) {
        throw new Error('user sign-in needs the app\'s clientSecret in credentials');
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
    /** The PKCE verifier, so only the link that started a sign-in can redeem its code. */
    v: string;
    /** Set by the first callback to arrive, so a second (a double load, a retry) is turned away. */
    claimed?: boolean;
    /** After GitHub sign-in: the grant waiting for confirmation, and the confirm page's token. */
    grant?: StoredUser;
    c?: string;
  }
  type PendingSignIns = Record<string, PendingSignIn>;

  /**
   * Edits the pending sign-ins. A grant that leaves the record without being
   * confirmed, because it expired or was replaced, is revoked, so no token
   * stays live on GitHub that nothing holds. `fn` returns the entries it
   * removed this way in `dropped`.
   */
  async function editSignIns<T>(fn: (pending: PendingSignIns, dropped: PendingSignIn[]) => T): Promise<T> {
    const dropped: PendingSignIn[] = [];
    const out = await editPending<PendingSignIn, T>(SIGN_INS_KEY, (pending) => fn(pending, dropped), (e) => dropped.push(e));
    const grants = dropped.flatMap((e) => (e.grant ? [e.grant] : []));
    if (grants.length > 0) void revokeQuietly(grants);
    return out;
  }

  async function revokeQuietly(grants: StoredUser[]): Promise<void> {
    const client = await oauthClient().catch(() => null);
    if (!client) return;
    for (const grant of grants) await revokeUserToken(ep, client, grant.token).catch(() => undefined);
  }

  /** Takes every pending link for `userKey` out of the record. */
  function dropLinksFor(userKey: string, pending: PendingSignIns, dropped: PendingSignIn[]): void {
    for (const [n, entry] of Object.entries(pending)) {
      if (entry.k !== userKey) continue;
      delete pending[n];
      dropped.push(entry);
    }
  }

  async function signInUrl(userKey: string, options: SignInUrlOptions = {}): Promise<string> {
    checkUserKey(userKey);
    const label = cleanLabel(options.label);
    const client = await oauthClient();
    const root = base;
    const secret = await stateSecret();
    const state = signState(secret, now(), { p: 'user' }, SIGN_IN_TTL_MS);
    const claims = readState(secret, state, now()) as StatePayload;
    // PKCE: GitHub hands out the code only against this challenge, and redeems
    // it only with the verifier, which never leaves the store. A code that
    // leaks, from a proxy log say, is useless with any other link.
    const verifier = randomBytes(32).toString('base64url');
    await editSignIns((pending, dropped) => {
      // One link per person: a new one replaces any they had, so an old link
      // pasted somewhere by mistake stops working.
      dropLinksFor(userKey, pending, dropped);
      if (Object.keys(pending).length >= MAX_PENDING_SIGN_INS) {
        throw new Error('too many sign-in links are waiting to be used: try again in a few minutes');
      }
      pending[claims.n] = { k: userKey, e: claims.e, v: verifier, ...(label ? { label } : {}) };
    });
    const url = new URL(`${webUrl}/login/oauth/authorize`);
    url.searchParams.set('client_id', client.clientId);
    url.searchParams.set('redirect_uri', `${root}${basePath}${USER_CALLBACK}`);
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', createHash('sha256').update(verifier).digest('base64url'));
    url.searchParams.set('code_challenge_method', 'S256');
    // Ask which account, so a browser signed in as someone else doesn't pick for them.
    url.searchParams.set('prompt', 'select_account');
    return url.toString();
  }

  /** The sign-in routes skip `authorize`: anyone sent a sign-in link may reach them. */
  const signInContext = (req: Request): PageContext => ({ request: req, authorized: false });
  const signInFail = (req: Request, message: string, status = 400) =>
    html({ kind: 'sign-in-error', message }, signInContext(req), status);

  /**
   * GitHub's redirect after sign-in. It trades the code for a token and asks
   * whoever is in the browser to confirm linking that GitHub account to the
   * link's label. Nothing is saved until they do.
   */
  async function userCallback(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const fail = (message: string, status?: number) => signInFail(req, message, status);
    const secret = (await store.load()).stateSecret;
    const claims = secret ? readState(secret, url.searchParams.get('state'), now()) : null;
    if (!claims || claims.p !== 'user') {
      return fail('This sign-in link is not valid or has expired. Ask for a new one.');
    }
    // Claim the link. Only the first callback to arrive gets it: a second one,
    // from a double load or a retry, is told it was used and leaves the first
    // to finish, instead of failing its spent code and cancelling both.
    const entry = await editSignIns((pending) => {
      const found = pending[claims.n];
      if (!found || found.grant || found.claimed) return null;
      if (url.searchParams.get('error') || !url.searchParams.get('code')) delete pending[claims.n];
      else pending[claims.n] = { ...found, claimed: true };
      return found;
    });
    if (!entry) return fail('This sign-in link was already used. Ask for a new one.');
    if (url.searchParams.get('error')) return fail('Sign-in was cancelled. Ask for a new link to try again.');
    const code = url.searchParams.get('code') as string;

    let client: { clientId: string; clientSecret: string };
    let held: StoredUser;
    try {
      client = await oauthClient();
      const grant = await exchangeUserCode(ep, client, code, `${base}${basePath}${USER_CALLBACK}`, entry.v, now());
      held = { ...grant, ...(await getAuthenticatedUser(ep, grant.token)) };
    } catch (err) {
      // This callback holds the claim, so only it removes the entry, and only
      // while no grant is waiting in it.
      await editSignIns((pending) => {
        if (!pending[claims.n]?.grant) delete pending[claims.n];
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
    return html(
      {
        kind: 'confirm-sign-in',
        login: held.login,
        label: entry.label,
        action: `${basePath}${USER_CONFIRM}`,
        nonce: claims.n,
        token: confirmToken,
      },
      signInContext(req),
    );
  }

  /** The confirm page's answer: link the GitHub account, or don't. */
  async function userConfirm(req: Request): Promise<Response> {
    if (!sameOrigin(req)) return signInFail(req, 'Confirm the sign-in from its own page.', 403);
    // Checked before anything waits on the store: the confirm page posts a
    // small urlencoded form, and its fields have fixed shapes.
    const invalid = () => signInFail(req, 'This confirmation is not valid. Ask for a new link.');
    if (!(req.headers.get('content-type') ?? '').startsWith('application/x-www-form-urlencoded')) return invalid();
    if (Number(req.headers.get('content-length') ?? 0) > MAX_CONFIRM_BYTES) return invalid();
    const body = await req.text();
    if (body.length > MAX_CONFIRM_BYTES) return invalid();
    const form = new URLSearchParams(body);
    const nonce = form.get(CONFIRM_FIELDS.nonce) ?? '';
    const token = form.get(CONFIRM_FIELDS.token) ?? '';
    if (!/^[A-Za-z0-9_-]{16}$/.test(nonce) || !/^[A-Za-z0-9_-]{32}$/.test(token)) return invalid();
    const confirmed = form.get(CONFIRM_FIELDS.decision) === CONFIRM_DECISIONS.link;
    const entry = await editSignIns((pending) => {
      const found = pending[nonce];
      if (!found?.grant || !found.c || !sameSecret(found.c, token)) return null;
      delete pending[nonce];
      return found;
    });
    if (!entry?.grant) return signInFail(req, 'This confirmation is not valid or has expired. Ask for a new link.');
    const client = await oauthClient();
    const held = entry.grant;
    if (!confirmed) {
      await revokeUserToken(ep, client, held.token).catch(() => undefined);
      return html({ kind: 'sign-in-cancelled' }, signInContext(req));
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
    return html({ kind: 'signed-in', login: held.login, label: entry.label }, signInContext(req));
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
    // Links not used yet stop working too, so none can sign them back in.
    await editSignIns((pending, dropped) => dropLinksFor(userKey, pending, dropped));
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
    const unauthorized: PageContext = { request: req, authorized: false };
    if (!known) return html({ kind: 'error', message: 'Not found.' }, unauthorized, 404);
    // Anyone sent a sign-in link may finish it: the signed, single-use state is
    // the check, and setup's `authorize` (often admins only) doesn't apply.
    if (route === USER_CALLBACK) return userCallback(req);
    if (route === USER_CONFIRM) return userConfirm(req);
    if (!(await opts.authorize(req))) {
      return html({ kind: 'error', message: 'You are not allowed to set up this GitHub App.' }, unauthorized, 403);
    }
    if (route === '/create') return create(req);
    if (route === '/callback') return callback(req);
    if (route === '/installed') return installed(req);
    return home(req);
  }

  return {
    token: async (options) => (await installationToken(options)).token,
    installationToken,
    status,
    handle,
    users: { signInUrl, token: userToken, get: getUser, signOut },
  };
}

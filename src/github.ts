/**
 * The handful of GitHub REST calls an app makes about itself. Every failure
 * throws a GitHubAppError carrying the status, so a caller can tell "not
 * installed" (404) from "GitHub is down" (5xx).
 */

import type { StoredApp } from './store.js';

export class GitHubAppError extends Error {
  constructor(
    message: string,
    readonly status: number | null = null,
    /** GitHub's OAuth error code, e.g. `bad_refresh_token`, when it sent one. */
    readonly code: string | null = null,
  ) {
    super(message);
    this.name = 'GitHubAppError';
  }
}

export interface Endpoints {
  /** REST base, e.g. https://api.github.com. */
  apiUrl: string;
  /** Web base, e.g. https://github.com, where the OAuth endpoints are. */
  webUrl: string;
  fetch: typeof fetch;
}

async function call<T>(
  ep: Endpoints,
  method: string,
  path: string,
  auth: string | null,
  what: string,
  body?: Record<string, unknown>,
): Promise<T> {
  let res: Response;
  try {
    res = await ep.fetch(`${ep.apiUrl}${path}`, {
      method,
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        ...(auth ? { Authorization: `Bearer ${auth}` } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(15_000),
    });
  } catch (err) {
    throw new GitHubAppError(`${what}: ${err instanceof Error ? err.message : err}`);
  }
  const text = await res.text();
  if (!res.ok) {
    let message = text.slice(0, 200);
    try {
      message = (JSON.parse(text) as { message?: string }).message ?? message;
    } catch {
      // Not JSON; keep the text.
    }
    throw new GitHubAppError(`${what}: HTTP ${res.status} ${message}`, res.status);
  }
  return JSON.parse(text) as T;
}

interface ConversionResponse {
  id: number;
  slug: string;
  pem: string;
  client_id?: string;
  client_secret?: string;
  webhook_secret?: string | null;
  html_url?: string;
  owner?: { login?: string } | null;
}

/** Trades the one-time code from the manifest callback for the new app's credentials. */
export async function convertManifestCode(ep: Endpoints, code: string): Promise<StoredApp> {
  const app = await call<ConversionResponse>(
    ep,
    'POST',
    `/app-manifests/${encodeURIComponent(code)}/conversions`,
    null,
    'creating the GitHub App',
  );
  return {
    appId: String(app.id),
    slug: app.slug,
    privateKey: app.pem,
    clientId: app.client_id,
    clientSecret: app.client_secret,
    webhookSecret: app.webhook_secret ?? undefined,
    htmlUrl: app.html_url,
    owner: app.owner?.login,
  };
}

/** Permission levels by name, e.g. `{ issues: 'write', metadata: 'read' }`. */
export type Permissions = Record<string, string>;

/** The app as GitHub knows it, read with its own JWT: its slug, and the permissions it asks for. */
export function getApp(
  ep: Endpoints,
  jwt: string,
): Promise<{ id: number; slug: string; permissions?: Permissions }> {
  return call(ep, 'GET', '/app', jwt, 'reading the GitHub App');
}

export interface Installation {
  id: number;
  account: { login: string; type?: string } | null;
  /** What the installation has accepted. */
  permissions?: Permissions;
}

export function getInstallation(ep: Endpoints, jwt: string, id: number): Promise<Installation> {
  return call(ep, 'GET', `/app/installations/${id}`, jwt, 'reading the GitHub App installation');
}

/**
 * The app's installation on `owner`, an organization or a user, or null when
 * the app is not installed there.
 */
export async function findInstallation(
  ep: Endpoints,
  jwt: string,
  owner: string,
): Promise<Installation | null> {
  for (const kind of ['orgs', 'users']) {
    try {
      return await call<Installation>(
        ep,
        'GET',
        `/${kind}/${encodeURIComponent(owner)}/installation`,
        jwt,
        `finding the GitHub App installation on ${owner}`,
      );
    } catch (err) {
      if (!(err instanceof GitHubAppError && err.status === 404)) throw err;
    }
  }
  return null;
}

export interface InstallationToken {
  token: string;
  /** Milliseconds since the epoch. GitHub issues tokens for one hour. */
  expiresAt: number;
}

export interface InstallationTokenOptions {
  /**
   * Limit the token to these repositories of the installation, by name (no
   * owner). Without it, the token reaches every repository the app is
   * installed on. An empty list is an error, never the whole installation.
   */
  repositories?: string[];
}

export async function createInstallationToken(
  ep: Endpoints,
  jwt: string,
  installationId: number,
  options: InstallationTokenOptions = {},
): Promise<InstallationToken> {
  const out = await call<{ token: string; expires_at: string }>(
    ep,
    'POST',
    `/app/installations/${installationId}/access_tokens`,
    jwt,
    'minting a GitHub App installation token',
    options.repositories === undefined ? undefined : { repositories: options.repositories },
  );
  return { token: out.token, expiresAt: Date.parse(out.expires_at) };
}

/** A person's token for acting as them through the app, with its refresh token. */
export interface UserTokenGrant {
  token: string;
  /** Milliseconds since the epoch, or absent when the app's tokens don't expire. */
  expiresAt?: number;
  refreshToken?: string;
  refreshExpiresAt?: number;
}

interface OAuthTokenResponse {
  access_token?: string;
  expires_in?: number;
  refresh_token?: string;
  refresh_token_expires_in?: number;
  error?: string;
  error_description?: string;
}

/** GitHub's OAuth token endpoint, which answers errors with 200 and an `error` field. */
async function oauthToken(
  ep: Endpoints,
  params: Record<string, string>,
  what: string,
  nowMs: number,
): Promise<UserTokenGrant> {
  let res: Response;
  try {
    res = await ep.fetch(`${ep.webUrl}/login/oauth/access_token`, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
      signal: AbortSignal.timeout(15_000),
    });
  } catch (err) {
    throw new GitHubAppError(`${what}: ${err instanceof Error ? err.message : err}`);
  }
  let body: OAuthTokenResponse = {};
  try {
    body = (await res.json()) as OAuthTokenResponse;
  } catch {
    // Not JSON; reported below.
  }
  if (!res.ok || body.error || !body.access_token) {
    const detail = body.error_description ?? body.error ?? `HTTP ${res.status}`;
    throw new GitHubAppError(`${what}: ${detail}`, res.status, body.error ?? null);
  }
  return {
    token: body.access_token,
    expiresAt: body.expires_in ? nowMs + body.expires_in * 1000 : undefined,
    refreshToken: body.refresh_token,
    refreshExpiresAt: body.refresh_token_expires_in ? nowMs + body.refresh_token_expires_in * 1000 : undefined,
  };
}

/** Trades the code from a person's sign-in for their token. */
export function exchangeUserCode(
  ep: Endpoints,
  client: { clientId: string; clientSecret: string },
  code: string,
  redirectUri: string,
  codeVerifier: string,
  nowMs: number,
): Promise<UserTokenGrant> {
  return oauthToken(
    ep,
    {
      client_id: client.clientId,
      client_secret: client.clientSecret,
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    },
    'signing in to GitHub',
    nowMs,
  );
}

/** A new token for a person, from their refresh token. GitHub retires the old refresh token. */
export function refreshUserToken(
  ep: Endpoints,
  client: { clientId: string; clientSecret: string },
  refreshToken: string,
  nowMs: number,
): Promise<UserTokenGrant> {
  return oauthToken(
    ep,
    {
      client_id: client.clientId,
      client_secret: client.clientSecret,
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    },
    'renewing a GitHub sign-in',
    nowMs,
  );
}

export interface GitHubUser {
  login: string;
  id: number;
}

/** Who a user token belongs to. */
export async function getAuthenticatedUser(ep: Endpoints, token: string): Promise<GitHubUser> {
  const user = await call<GitHubUser>(ep, 'GET', '/user', token, 'reading the signed-in GitHub user');
  return { login: user.login, id: user.id };
}

/** Revokes a user token, so a sign-out also ends it on GitHub. */
export async function revokeUserToken(
  ep: Endpoints,
  client: { clientId: string; clientSecret: string },
  token: string,
): Promise<void> {
  const basic = Buffer.from(`${client.clientId}:${client.clientSecret}`).toString('base64');
  let res: Response;
  try {
    res = await ep.fetch(`${ep.apiUrl}/applications/${encodeURIComponent(client.clientId)}/token`, {
      method: 'DELETE',
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        Authorization: `Basic ${basic}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ access_token: token }),
      signal: AbortSignal.timeout(15_000),
    });
  } catch (err) {
    throw new GitHubAppError(`revoking a GitHub sign-in: ${err instanceof Error ? err.message : err}`);
  }
  // 404: GitHub no longer knows the token, which is the outcome we wanted.
  if (!res.ok && res.status !== 404) {
    throw new GitHubAppError(`revoking a GitHub sign-in: HTTP ${res.status}`, res.status);
  }
}

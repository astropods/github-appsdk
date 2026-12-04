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
  ) {
    super(message);
    this.name = 'GitHubAppError';
  }
}

export interface Endpoints {
  /** REST base, e.g. https://api.github.com. */
  apiUrl: string;
  fetch: typeof fetch;
}

async function call<T>(
  ep: Endpoints,
  method: string,
  path: string,
  auth: string | null,
  what: string,
): Promise<T> {
  let res: Response;
  try {
    res = await ep.fetch(`${ep.apiUrl}${path}`, {
      method,
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        ...(auth ? { Authorization: `Bearer ${auth}` } : {}),
      },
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
  };
}

/** The app as GitHub knows it, read with its own JWT. Used to learn a provided app's slug. */
export function getApp(ep: Endpoints, jwt: string): Promise<{ id: number; slug: string }> {
  return call(ep, 'GET', '/app', jwt, 'reading the GitHub App');
}

export interface Installation {
  id: number;
  account: { login: string; type?: string } | null;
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

export async function createInstallationToken(
  ep: Endpoints,
  jwt: string,
  installationId: number,
): Promise<InstallationToken> {
  const out = await call<{ token: string; expires_at: string }>(
    ep,
    'POST',
    `/app/installations/${installationId}/access_tokens`,
    jwt,
    'minting a GitHub App installation token',
  );
  return { token: out.token, expiresAt: Date.parse(out.expires_at) };
}

/**
 * The GitHub App manifest: what the setup page asks GitHub to create. GitHub
 * shows it to the person creating the app, who can still rename it there.
 * App names are unique across github.com, so a second deployment needs its own.
 */

export type Permission = 'read' | 'write';

export interface ManifestOptions {
  /** The app's name on GitHub. */
  name: string;
  description?: string;
  /** Permissions the app asks for, e.g. `{ issues: 'write', members: 'read' }`. */
  permissions: Record<string, Permission>;
  /** Webhook events to subscribe to. None by default, and then no webhook is set up. */
  events?: string[];
  /** Webhook URL, needed only when `events` is set. */
  webhookUrl?: string;
  /** Let accounts other than the owner install it. False by default. */
  public?: boolean;
}

export interface ManifestUrls {
  /** The agent's public home page. */
  homeUrl: string;
  /** Where GitHub sends the browser with the one-time code after creating the app. */
  redirectUrl: string;
  /** Where GitHub sends the browser after the app is installed. */
  setupUrl: string;
}

export function buildManifest(opts: ManifestOptions, urls: ManifestUrls): Record<string, unknown> {
  const events = opts.events ?? [];
  if (events.length > 0 && !opts.webhookUrl) {
    throw new Error('a GitHub App manifest with events needs a webhookUrl');
  }
  return {
    name: opts.name,
    ...(opts.description ? { description: opts.description } : {}),
    url: urls.homeUrl,
    redirect_url: urls.redirectUrl,
    setup_url: urls.setupUrl,
    setup_on_update: true,
    public: opts.public ?? false,
    default_permissions: { metadata: 'read', ...opts.permissions },
    default_events: events,
    ...(events.length > 0
      ? { hook_attributes: { url: opts.webhookUrl, active: true } }
      : { hook_attributes: { url: urls.homeUrl, active: false } }),
  };
}

export type OwnerType = 'organization' | 'user';

/** Where the browser posts the manifest: the owner's "new GitHub App" page. */
export function manifestPostUrl(webUrl: string, owner: string, ownerType: OwnerType, state: string) {
  const base =
    ownerType === 'organization'
      ? `${webUrl}/organizations/${encodeURIComponent(owner)}/settings/apps/new`
      : `${webUrl}/settings/apps/new`;
  return `${base}?state=${encodeURIComponent(state)}`;
}

/** The app's install page, where an owner picks the account and repositories. */
export const installUrl = (webUrl: string, slug: string) =>
  `${webUrl}/apps/${encodeURIComponent(slug)}/installations/new`;

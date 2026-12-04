# @astropods/github-appsdk

Run an agent on GitHub as its own GitHub App instead of a person's token. Changes
it makes are signed by the app (`<app>[bot]`), and it gets the app's own rate
limit and permissions.

The SDK gets the app one of two ways:

- **Bring your own.** Pass an existing app's ID and private key. Use this when the
  app already exists, so a redeploy, a lost volume or a second environment never
  creates another one.
- **Create it from a setup page.** The SDK serves a page that walks GitHub's
  [App manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest):
  one click creates an app with the permissions you declare, and the credentials
  go to a store you choose.

Either way an owner of the account installs the app on GitHub (GitHub has no
API for that on an organization), and `token()` then mints installation tokens.

## Install

```sh
bun add @astropods/github-appsdk
```

No runtime dependencies. Needs `fetch` and `node:crypto` (Node 20+ or Bun).

## Use

```ts
import { createGitHubApp, fileStore } from '@astropods/github-appsdk';

const github = createGitHubApp({
  owner: 'my-org',

  // Bring your own app. Leave out to create one from the setup page.
  credentials: process.env.GITHUB_APP_ID
    ? {
        appId: process.env.GITHUB_APP_ID,
        privateKey: process.env.GITHUB_APP_PRIVATE_KEY ?? '',
        installationId: Number(process.env.GITHUB_APP_INSTALLATION_ID) || undefined,
      }
    : undefined,

  // What the setup page asks GitHub to create.
  manifest: {
    name: 'my-agent',
    permissions: { issues: 'write', members: 'read' },
  },

  // Keep a created app, and the installation, across restarts.
  store: fileStore('/data/github-app.json'),

  publicUrl: process.env.ASTRO_EXTERNAL_AGENT_URL ?? 'http://localhost:8080',

  // Who may open the setup page. Required: the SDK has no opinion here.
  authorize: (req) => isAdmin(req),
});

// Serve the setup page next to your own routes.
Bun.serve({
  port: 8080,
  fetch: async (req) => (await github.handle(req)) ?? new Response('Not found', { status: 404 }),
});

// Call GitHub as the app.
const token = await github.token();
```

### Setup routes

`handle(req)` serves these under `basePath` (default `/github-app`) and returns
`null` for anything else:

| Route | What it does |
|---|---|
| `GET /github-app` | Status: create the app, install it, or ready |
| `POST /github-app/create` | Sends the browser to GitHub with the manifest |
| `GET /github-app/callback` | GitHub's redirect after creating the app: stores the credentials, then sends the browser to install it |
| `GET /github-app/installed` | GitHub's redirect after installing: checks the installation is this app's, on `owner`, and keeps it |

With `credentials` given, only the status and installed routes exist.

### Tokens

- `token()` returns an installation token for `owner`, cached until five minutes
  before it expires. Concurrent callers share one request.
- `installationToken()` returns the token with its expiry, to hand to another
  process that can't hold the private key.
- The installation is taken from `credentials.installationId`, or the store, or
  looked up on `owner` (as an organization, then a user) and remembered.
- A remembered installation GitHub no longer has is forgotten, so the next call
  looks again.
- Before the app exists or is installed, `token()` throws `NotReadyError`, whose
  message says where to go.

`status()` reports where the app came from (`provided`, `created` or `none`),
its slug, the install link, and whether it's `ready`.

## Security

- **`authorize` guards setup.** Every setup route calls it, including GitHub's
  redirects. Gate it on a verified identity, e.g. an email allowlist checked
  against your load balancer's signed identity header.
- **The callback can't be forged.** The `state` sent to GitHub is signed with a
  secret kept in the store and expires after GitHub's one-hour limit. It's
  replaced once used.
- **Setup starts only from the setup page.** `POST /create` refuses requests a
  browser marks as cross-site, or that carry another `Origin`.
- **One app per store.** Creating a second app over an existing one is refused,
  so a click doesn't leave an orphaned app on GitHub.
- **Only this app's installation on `owner` is kept.** The installed redirect is
  checked with the app's own JWT.
- **The store holds the private key.** `fileStore` writes `0600` atomically.
  Anyone who can read it can act as the app. Put it on a volume no other
  component mounts.

## Things to know

- **App names are unique across github.com.** GitHub shows the manifest before
  creating the app and the name can be changed there.
- **Installing needs an org owner** when the app asks for organization
  permissions (members, projects, issue types).
- **Some data is visible only to an app installed on the org.** For example,
  SAML identities are readable with `members: read` when SAML is configured on
  the organization, not the enterprise.

## Develop

```sh
bun install
bun test
bun run typecheck
bun run build
```

## License

Apache-2.0

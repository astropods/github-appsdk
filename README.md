Run an agent on GitHub as its own GitHub App instead of a person's token. Changes
it makes are signed by the app (`<app>[bot]`), and it gets the app's own rate
limit and permissions.

The SDK gets the app one of two ways:

- **Bring your own.** Pass an existing app's client ID and private key. Use this
  when the app already exists, so a redeploy, a lost volume or a second
  environment never creates another one. The app ID, slug and installation are
  looked up from those.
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
import { createGitHubApp, encryptedFileStore } from '@astropods/github-appsdk';

const github = createGitHubApp({
  owner: 'my-org',

  // Bring your own app. Leave out to create one from the setup page.
  credentials: process.env.GITHUB_APP_CLIENT_ID
    ? {
        clientId: process.env.GITHUB_APP_CLIENT_ID,
        privateKey: process.env.GITHUB_APP_PRIVATE_KEY ?? '',
        // Only for user sign-in.
        clientSecret: process.env.GITHUB_APP_CLIENT_SECRET,
      }
    : undefined,

  // What the setup page asks GitHub to create.
  manifest: {
    name: 'my-agent',
    permissions: { issues: 'write', members: 'read' },
  },

  // Keep a created app, the installation and sign-ins across restarts,
  // encrypted with a key you keep as a secret.
  store: encryptedFileStore({ file: '/data/github-app.secrets', key: process.env.GITHUB_APP_STORE_KEY ?? '' }),

  // Where browsers reach this agent, from configuration. Never from a request.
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

### Your own page layout

Every page the SDK serves (setup status, errors, the sign-in confirm page and
its results) is plain HTML of its own. To show them in your site's layout, pass
`renderPage(page, status, context)`: it gets the page, a `Page` with a `kind`
and the values to show, the status it's sent with, and a `PageContext`, and
returns the page's HTML as a string, synchronously, or `undefined` to keep the
SDK's. A renderer that takes only `(page, status)` works too.

`context.request` is the request the page answers. Its body may already have
been read (the sign-in confirm route reads it), so use only its URL and
headers. `context.authorized` is true only when `authorize` passed it. It is false on a 404, on the page that
refuses a request `authorize` rejected, and on the sign-in pages, which anyone
sent a sign-in link may reach. Leave admin-only parts of your layout, such as
links to your other admin pages, off a page that isn't authorized.

```ts
import type { Page, PageContext } from '@astropods/github-appsdk';

const github = createGitHubApp({
  ...options,
  renderPage: (page: Page, status: number, { authorized }: PageContext) =>
    page.kind === 'confirm-sign-in' ? myLayout(confirmBody(page), { adminNav: authorized }) : undefined,
});
```

The SDK still sends every header, the Content-Security-Policy among them, so a
page you render can run no script at all, loads nothing, and posts forms only
to this agent or to GitHub. So the `redirect-form` page hands the manifest to
GitHub with a button the person clicks, not a script that submits it. Escape
every value you take from `page`: the SDK escapes only its own pages, and
exports the `escapeHtml` it uses. Keep every form's `action` and `method` as the page gives
them, and name its fields with the SDK's constants:

| Page | Form | Fields |
|---|---|---|
| `redirect-form` | `method="post"` and `action` from the page, with a visible submit button | a hidden `MANIFEST_FIELD` holding `page.manifest` |
| `confirm-sign-in` | | hidden `CONFIRM_FIELDS.nonce` and `CONFIRM_FIELDS.token` holding `page.nonce` and `page.token`; submit buttons named `CONFIRM_FIELDS.decision`, valued `CONFIRM_DECISIONS.link` or `CONFIRM_DECISIONS.cancel` |

```ts
import { CONFIRM_DECISIONS, CONFIRM_FIELDS, escapeHtml } from '@astropods/github-appsdk';

const confirmBody = (p: Extract<Page, { kind: 'confirm-sign-in' }>) => `
<form method="post" action="${escapeHtml(p.action)}">
  <input type="hidden" name="${CONFIRM_FIELDS.nonce}" value="${escapeHtml(p.nonce)}">
  <input type="hidden" name="${CONFIRM_FIELDS.token}" value="${escapeHtml(p.token)}">
  <button name="${CONFIRM_FIELDS.decision}" value="${CONFIRM_DECISIONS.link}">Link @${escapeHtml(p.login)}</button>
  <button name="${CONFIRM_FIELDS.decision}" value="${CONFIRM_DECISIONS.cancel}">Cancel</button>
</form>`;
```

If `renderPage` throws, or returns anything but a string or `undefined` (a
promise from an async function, say), the SDK logs the error and sends its own
page instead, with the same status and headers, so a sign-in that already went through still
shows as done.

### Secrets

Everything the SDK keeps is secret: a created app's private key and client
secret, and the tokens of people who signed in. It goes to a `SecretStore`, and
nothing is ever written to disk in the clear.

- `memorySecretStore()` is the default. It's gone on restart.
- `encryptedFileStore({ file, key })` keeps one file encrypted with AES-256-GCM,
  written atomically with mode `0600`. The key is 32 random bytes in base64 that
  you provide, from `npx @astropods/github-appsdk keygen` or
  `openssl rand -base64 32`. Keep it as a secret, apart from the file. **Lose the
  key and the file can't be read.** Delete it and set up again. One process
  should own the file.
- **What the encryption doesn't cover.** The key must be random: the store
  accepts any 32 bytes, so a key derived from a passphrase is only as strong as
  the passphrase. The file isn't bound to one deployment or point in time, so
  two deployments sharing a key can read each other's files, and an older copy
  of a file put back in place is accepted. Give each deployment its own key,
  and protect the volume against writes as well as reads.
- For a database or a vault, implement `SecretStore` (`get`, `set`, `delete`).
  Your implementation is responsible for keeping values encrypted at rest.

### Tokens

- `token()` returns an installation token for `owner`, cached until five minutes
  before it expires. Concurrent callers share one request.
- `installationToken()` returns the token with its expiry, to hand to another
  process that can't hold the private key.
- `token({ repositories: ['name'] })` and `installationToken({ repositories })`
  limit the token to those repositories of the installation, by name alone.
  Hand a process that works on one repository a token for that repository, so
  a leak can't reach the others. Each scope is cached on its own; names match
  without regard to case. An empty list throws: it never widens to the whole
  installation.
- The installation is taken from the store, or looked up on `owner` (as an
  organization, then a user) and remembered. An app installs once per account,
  so the lookup always finds the right one.
- The app's JWT is signed with its client ID, as GitHub recommends. A provided
  app's ID and slug come from `GET /app`, which `status()` reads each time
  along with the permissions the app asks for.
- A remembered installation GitHub no longer has is forgotten, so the next call
  looks again.
- Before the app exists or is installed, `token()` throws `NotReadyError`, whose
  message says where to go.

`status()` reports where the app came from (`provided`, `created` or `none`),
its slug, the install link, whether it's `ready`, and its `permissions`. It's
`ready` only once GitHub confirms the installation. An installation GitHub no
longer has is forgotten, and the status says to install the app again. If
GitHub can't be reached, `ready` is false and `error` says why.

### User sign-in

With `userSignIn: true`, people can sign in to GitHub through the app, so it can
act as them, for example to comment as the person who asked.

```ts
const github = createGitHubApp({ ...options, userSignIn: true });

try {
  await commentAs(await github.users.token(slackUserId));
} catch (err) {
  if (err instanceof SignInRequiredError) {
    const link = await github.users.signInUrl(slackUserId, { label: `Slack user @${handle}` });
    sendPrivately(slackUserId, link);
  }
}
```

- **Each person is kept under a key you pick**, such as their chat user ID.
- **`signInUrl(key, { label })` is a link that works once, for ten minutes.**
  Send it only to that person, privately. GitHub asks which account to use.
  Neither the key nor the label is in the link: both are kept in the store
  under the link's nonce, and taken out when it's used, so a link works once
  across restarts too.
- **Nothing is linked until the person confirms.** After GitHub sign-in, a page
  asks them to link GitHub `@login` to the link's `label`, with a Confirm and a
  Cancel button. That covers the forwarded link: if Mallory sends Alice her
  link, Alice sees it would link her GitHub account to "Slack user @mallory"
  and can cancel. Cancel revokes the token. Give every link a `label` the
  person will recognize. Without one, the page can only say "the account that
  asked for this link".
- **Build the label from an ID that can't be changed.** For example
  `Slack user U012AB3CD (@alice) in acme.slack.com`, never a display name
  alone: anyone can rename themselves "alice" and forward their link to Alice.
  The SDK removes control, invisible and bidi characters, so a label can't be
  made to look like something else.
- **Whoever confirms decides which GitHub account `key` acts as.** A label and
  the confirm step make a forwarded link visible to the person who opens it,
  but they can't stop someone who confirms anyway. Send links privately.
- **`token(key)` returns their token.** It's renewed when it's close to
  expiring, once for concurrent callers. When the sign-in can't be renewed it
  throws `SignInRequiredError`.
- **`get(key)`** says who they signed in as. **`signOut(key)`** forgets the
  token, then revokes it on GitHub. It returns `{ signedOut, revoked, error }`:
  when GitHub doesn't confirm the revocation, the token is still forgotten but
  stays valid on GitHub until it expires, so tell the person. Tokens replaced by
  a newer sign-in, or got by a renewal that lost a race, are revoked on a best
  effort, and expire on their own after eight hours.
- **The routes are `GET <basePath>/user/callback`** (GitHub's redirect) and
  **`POST <basePath>/user/confirm`** (the confirm page). A created app gets the
  callback registered. For a provided app, add it on the app's settings page and pass
  `clientSecret` in `credentials`. `authorize` doesn't apply to
  either, since people who sign in aren't setup admins. The signed, single-use
  state is the check on the callback. The confirm needs the same origin and a
  one-time token from the confirm page.
- `onUserSignIn(key, user)` runs after a sign-in, for example to confirm it in
  chat. The sign-in is already saved, so an error it throws is ignored: handle
  and report your own.
- **Renewal never undoes a sign-out or a newer sign-in.** If someone signs out
  or signs in again while their token is being renewed, that wins, and the
  token the renewal got is revoked.
- **Writes are serialized within a process.** Several processes sharing one
  store need a `SecretStore` that does its own locking.

## Security

- **The public URL decides where GitHub sends secrets.** Every link the SDK
  hands GitHub is built on `publicUrl`. That includes the manifest's redirect,
  where GitHub sends the one-time code that anyone holding can trade, with no
  password, for the new app's private key. So `publicUrl` is a string from
  configuration, and the SDK never reads a request's Host or `X-Forwarded-*`
  headers, which a client sets.
- **`authorize` guards setup.** Every setup route calls it, including GitHub's
  redirects. Gate it on a verified identity, e.g. an email allowlist checked
  against your load balancer's signed identity header.
- **The callback can't be forged or replayed.** The `state` sent to GitHub is
  signed with a secret kept in the store and expires after GitHub's one-hour
  limit. It works once, even when setup fails, and only in the browser that
  started it, which holds an HttpOnly `SameSite=Lax` cookie set by
  `POST /create`.
- **Only an app owned by `owner` is adopted.** The callback checks the owner
  GitHub reports for the new app, so a code for an app someone else made can't
  hand this deployment their app and key. If two setups finish at once, the
  first app is kept.
- **Setup starts only from the setup page.** `POST /create` refuses requests a
  browser marks as cross-site, or that carry another `Origin`.
- **One app per store.** Creating a second app over an existing one is refused,
  so a click doesn't leave an orphaned app on GitHub.
- **Only this app's installation on `owner` is kept.** The installed redirect is
  checked with the app's own JWT.
- **Secrets are encrypted at rest.** See [Secrets](#secrets). Anyone with both
  the store and its key can act as the app and as everyone who signed in.
- **A sign-in can't be forged or replayed.** Its `state` is signed, works once
  and expires after ten minutes. Whose sign-in it is stays in the store, out of
  the URL, and PKCE ties GitHub's code to the link that started it. A setup
  state is not accepted as a sign-in state.

## Things to know

- **App names are unique across github.com.** GitHub shows the manifest before
  creating the app and the name can be changed there.
- **Installing needs an org owner** when the app asks for organization
  permissions (members, projects, issue types).
- **Some data is visible only to an app installed on the org.** For example,
  SAML identities are readable with `members: read` when SAML is configured on
  the organization, not the enterprise.

## Example

[`examples/starter`](examples/starter) is a small local server that walks the whole
flow: create and install the app, call GitHub with installation tokens, sign in
as yourself, and call GitHub as you. Secrets go to an
`encryptedFileStore`. Start there to see the SDK end to end.

## Develop

```sh
bun install
bun test
bun run typecheck
bun run build
```

## License

Apache-2.0

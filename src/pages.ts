/**
 * The setup pages. Plain HTML with no script except the one that submits the
 * manifest, because GitHub's manifest flow needs a real browser form POST.
 * Every value written into a page is escaped.
 */

import { createHash } from 'node:crypto';
import type { AppStatus } from './app.js';

export type Page =
  | { kind: 'status'; status: AppStatus; owner: string; createPath: string; publicUrl: string }
  | { kind: 'redirect-form'; action: string; manifest: string }
  | { kind: 'error'; message: string }
  | { kind: 'confirm-sign-in'; login: string; label?: string; action: string; nonce: string; token: string }
  | { kind: 'signed-in'; login: string; label?: string }
  | { kind: 'sign-in-cancelled' }
  | { kind: 'sign-in-error'; message: string };

/**
 * The `id` of the `redirect-form` page's form. `SUBMIT_SCRIPT` submits the
 * element with this id, so a host page that renders the form must give it.
 */
export const MANIFEST_FORM_ID = 'manifest';

/** The name of the `redirect-form` page's hidden input, whose value is `page.manifest`. */
export const MANIFEST_FIELD = 'manifest';

/**
 * The field names the `confirm-sign-in` form posts, and the confirm route reads:
 * hidden `nonce` and `token` inputs holding `page.nonce` and `page.token`, and
 * a `decision` on each submit button.
 */
export const CONFIRM_FIELDS = { nonce: 'n', token: 'c', decision: 'decision' } as const;

/** The values of the confirm form's `decision`: only `link` links the account. */
export const CONFIRM_DECISIONS = { link: 'link', cancel: 'cancel' } as const;

/** The pages' one script, which submits the manifest form. Allowed by hash in the CSP. */
export const SUBMIT_SCRIPT = `document.getElementById('${MANIFEST_FORM_ID}').submit();`;

/**
 * The pages' Content-Security-Policy: nothing loads from anywhere, the inline
 * style and the one script (by hash) run, forms post only to this agent or to
 * GitHub, and no site may frame them.
 */
export function contentSecurityPolicy(webUrl: string): string {
  const script = createHash('sha256').update(SUBMIT_SCRIPT).digest('base64');
  return [
    "default-src 'none'",
    "style-src 'unsafe-inline'",
    `script-src 'sha256-${script}'`,
    `form-action 'self' ${new URL(webUrl).origin}`,
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ].join('; ');
}

/**
 * Escapes a value for HTML text or a quoted attribute, as the SDK's own pages
 * do. Exported as `escapeHtml`, so a host that forgets the import gets an error
 * rather than the global `escape`.
 */
export const escape = (value: string): string =>
  value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const shell = (title: string, body: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
<style>
  body { font: 16px/1.5 system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1rem; color: #1f2328; }
  h1 { font-size: 1.4rem; }
  code { background: #f6f8fa; padding: 0 .25rem; border-radius: 4px; }
  .button { display: inline-block; background: #1f883d; color: #fff; border: 1px solid transparent; border-radius: 6px; padding: .5rem 1rem; font: inherit; line-height: 1.5; cursor: pointer; text-decoration: none; }
  .button.secondary { background: #f6f8fa; color: #1f2328; border-color: #d1d9e0; }
  .note { color: #59636e; }
  .error { color: #d1242f; }
</style>
</head>
<body>
${body}
</body>
</html>`;

function statusBody(p: Extract<Page, { kind: 'status' }>): string {
  const s = p.status;
  const owner = `<code>${escape(p.owner)}</code>`;
  const problem = s.error ? `<p class="error">${escape(s.error)}</p>` : '';
  if (s.source === 'none') {
    return `<h1>Set up the GitHub App</h1>
<p>This agent works on GitHub as its own app. Create the app on ${owner} and it will be configured with the permissions this agent needs. You need to be an owner of ${owner}.</p>
<form method="post" action="${escape(p.createPath)}"><button class="button" type="submit">Create the GitHub App</button></form>
<p class="note">GitHub shows the app before creating it, and you can rename it there. Names are unique across GitHub.</p>`;
  }
  const where = s.source === 'provided' ? 'configured for this agent' : 'created for this agent';
  if (!s.ready) {
    const install = s.installUrl
      ? `<p><a class="button" href="${escape(s.installUrl)}">Install it on ${escape(p.owner)}</a></p>`
      : '';
    return `<h1>Install the GitHub App</h1>
<p>The app${s.slug ? ` <code>${escape(s.slug)}</code>` : ''} is ${where}, but it is not installed on ${owner} yet. An owner of ${owner} has to install it.</p>
${install}${problem}`;
  }
  const missing = Object.entries(s.permissions?.missing ?? {});
  const drift = missing.length
    ? `<p class="error">The installation lacks permissions this agent asks for: ${missing
        .map(([name, level]) => `<code>${escape(name)}: ${escape(level)}</code>`)
        .join(', ')}. Add them on the app's settings page, then accept the change on the installation.</p>`
    : '';
  return `<h1>The GitHub App is ready</h1>
<p>The app${s.slug ? ` <code>${escape(s.slug)}</code>` : ''} is ${where} and installed on ${owner}. GitHub changes made by this agent are signed by the app.</p>
${drift}${s.installUrl ? `<p class="note">To change which repositories it can reach, open <a href="${escape(s.installUrl)}">its installation</a>.</p>` : ''}${problem}`;
}

export function page(p: Page): string {
  switch (p.kind) {
    case 'status':
      return shell('GitHub App', statusBody(p));
    case 'redirect-form':
      return shell(
        'Creating the GitHub App',
        `<p>Taking you to GitHub to create the app.</p>
<form id="${MANIFEST_FORM_ID}" method="post" action="${escape(p.action)}">
<input type="hidden" name="${MANIFEST_FIELD}" value="${escape(p.manifest)}">
<noscript><button class="button" type="submit">Continue to GitHub</button></noscript>
</form>
<script>${SUBMIT_SCRIPT}</script>`,
      );
    case 'error':
      return shell('GitHub App', `<h1>GitHub App</h1><p class="error">${escape(p.message)}</p>`);
    case 'confirm-sign-in': {
      const whose = p.label ? `<strong>${escape(p.label)}</strong>` : 'the account that asked for this link';
      return shell(
        'Link your GitHub account?',
        `<h1>Link your GitHub account?</h1>
<p>This links GitHub <code>@${escape(p.login)}</code> to ${whose}. It will then be able to act on GitHub as you.</p>
<p class="note">Only continue if that is you. If someone sent you this link, cancel.</p>
<form method="post" action="${escape(p.action)}">
<input type="hidden" name="${CONFIRM_FIELDS.nonce}" value="${escape(p.nonce)}">
<input type="hidden" name="${CONFIRM_FIELDS.token}" value="${escape(p.token)}">
<button class="button" type="submit" name="${CONFIRM_FIELDS.decision}" value="${CONFIRM_DECISIONS.link}">Link @${escape(p.login)}</button>
<button class="button secondary" type="submit" name="${CONFIRM_FIELDS.decision}" value="${CONFIRM_DECISIONS.cancel}">Cancel</button>
</form>`,
      );
    }
    case 'signed-in':
      return shell(
        'Signed in to GitHub',
        `<h1>Signed in to GitHub</h1>
<p>GitHub <code>@${escape(p.login)}</code> is linked${p.label ? ` to <strong>${escape(p.label)}</strong>` : ''}. You can close this tab.</p>`,
      );
    case 'sign-in-cancelled':
      return shell(
        'Nothing was linked',
        '<h1>Nothing was linked</h1><p>Your GitHub account was not linked, and the sign-in was revoked. You can close this tab.</p>',
      );
    case 'sign-in-error':
      return shell('GitHub sign-in', `<h1>GitHub sign-in</h1><p class="error">${escape(p.message)}</p>`);
  }
}

/**
 * The setup pages. Plain HTML with no script except the one that submits the
 * manifest, because GitHub's manifest flow needs a real browser form POST.
 * Every value written into a page is escaped.
 */

import type { AppStatus } from './app.js';

export type Page =
  | { kind: 'status'; status: AppStatus; owner: string; createPath: string; publicUrl: string }
  | { kind: 'redirect-form'; action: string; manifest: string }
  | { kind: 'error'; message: string }
  | { kind: 'signed-in'; login: string }
  | { kind: 'sign-in-error'; message: string };

const escape = (value: string) =>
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
  .button { display: inline-block; background: #1f883d; color: #fff; border: 0; border-radius: 6px; padding: .5rem 1rem; font: inherit; cursor: pointer; text-decoration: none; }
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
<form id="manifest" method="post" action="${escape(p.action)}">
<input type="hidden" name="manifest" value="${escape(p.manifest)}">
<noscript><button class="button" type="submit">Continue to GitHub</button></noscript>
</form>
<script>document.getElementById('manifest').submit();</script>`,
      );
    case 'error':
      return shell('GitHub App', `<h1>GitHub App</h1><p class="error">${escape(p.message)}</p>`);
    case 'signed-in':
      return shell(
        'Signed in to GitHub',
        `<h1>Signed in to GitHub</h1>
<p>You are signed in as <code>@${escape(p.login)}</code>. You can close this tab.</p>
<p class="note">If that is not your account, sign out and send the request again.</p>`,
      );
    case 'sign-in-error':
      return shell('GitHub sign-in', `<h1>GitHub sign-in</h1><p class="error">${escape(p.message)}</p>`);
  }
}

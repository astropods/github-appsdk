# Starter example

A small local server that uses [`@astropods/github-appsdk`](https://github.com/astropods/github-appsdk) to create a GitHub App and install it. It calls GitHub with installation tokens, and lets you sign in as yourself and call GitHub as you.

It imports `@astropods/github-appsdk` like any app would. Inside this repo, `tsconfig.json` maps that name to `../../src`, so it always runs the SDK you have checked out, with nothing to install. In your own project, `bun add @astropods/github-appsdk` and drop the mapping.

## Run it

```sh
cd examples/starter
cp .env.example .env    # set GITHUB_OWNER
bun run keygen          # paste the output into .env as GITHUB_APP_STORE_KEY
bun start               # or `bun run dev` to restart when the example or the SDK changes
```

Open **http://localhost:3000**. Use `localhost` rather than `127.0.0.1`. GitHub only redirects to the URL the app was registered with, and the SDK refuses a create request from another origin.

1. Go to **Setup page**, then **Create the GitHub App**. GitHub shows the app (`appsdk-starter-<owner>`, Issues read, Metadata read, no webhook, and a sign-in callback) before creating it.
2. GitHub redirects back, and the setup page sends you on to install the app. Pick a repository or two.
3. Go to **/status** to see the permissions the installation has (`granted`), what the app asks for on GitHub (`requested`), and anything the code asks for that it lacks (`missing`). Then go to **/repos** and **/token**. Both use the app's installation token. The token's fingerprint stays the same across reloads, because the SDK caches it.
4. Go to **/signin**. GitHub asks which account to use, then sends you back to a page asking you to confirm linking that account to "the starter on this machine". Click **Link**. **/me** asks GitHub who you are with your own token, and shows when it expires.
5. Click **Sign out** on the home page. It forgets your token and revokes it on GitHub.

## Where secrets go

Everything is kept in `.data/secrets.json`, encrypted with `GITHUB_APP_STORE_KEY`: the app's private key and client secret, the installation, and your sign-in. Look at the file and you'll see only ciphertext. Restart the server with the same key and it picks everything up again. Start it with a different key and it refuses, saying the store can't be recovered. To start over, delete `.data/`. The app on GitHub stays until you delete it at **Settings → Developer settings → GitHub Apps**.

## Things to try

- **Personal account or organization.** `GITHUB_OWNER_TYPE=user` (the default here) creates the app on your own account, so you don't need an org owner. Set it to `organization` and `GITHUB_OWNER` to an org you own to test the org flow.
- **Bring your own app.** Set `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY` from the app's settings page. For sign-in, also set `GITHUB_APP_CLIENT_ID` and `GITHUB_APP_CLIENT_SECRET`, and add `http://localhost:3000/github-app/user/callback` as a callback URL there.
- **A link works once.** Open `/signin`, copy the GitHub URL, and finish the sign-in. Then open the copied URL again. The second callback is refused.
- **Uninstall.** Uninstall the app on GitHub and reload `/repos`. The SDK forgets the stale installation and points you back to the setup page.
- **Refused requests.** `curl -X POST -H 'Origin: https://evil.example' http://localhost:3000/github-app/create` gets 403. Once an app exists, a second create gets 409.

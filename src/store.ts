/**
 * The app's own state, kept as one JSON value in the secret store: a created
 * app's credentials, the installation, and the secret that signs `state`.
 */

import type { SecretStore } from './secrets.js';

/** An app created through the manifest flow, as GitHub returned it. */
export interface StoredApp {
  appId: string;
  slug: string;
  privateKey: string;
  clientId?: string;
  clientSecret?: string;
  webhookSecret?: string;
  /** The app's page on GitHub, e.g. https://github.com/apps/<slug>. */
  htmlUrl?: string;
  /** The account GitHub says owns the app. */
  owner?: string;
}

export interface StoredState {
  app?: StoredApp;
  /** The installation on the configured owner, once found or chosen. */
  installationId?: number;
  /** Signs the `state` of the setup and sign-in flows, so a callback can't be forged. */
  stateSecret?: string;
}

/** The secret store key the app's state is kept under. */
export const APP_STATE_KEY = 'github-app';

export interface StateStore {
  load(): Promise<StoredState>;
  save(state: StoredState): Promise<void>;
}

export function stateStore(secrets: SecretStore): StateStore {
  return {
    async load() {
      const raw = await secrets.get(APP_STATE_KEY);
      return raw ? (JSON.parse(raw) as StoredState) : {};
    },
    save: (state) => secrets.set(APP_STATE_KEY, JSON.stringify(state)),
  };
}

/**
 * Where an app created through the setup page keeps its credentials, so a
 * restart finds the same app instead of asking for a new one. An app whose
 * credentials are passed in as configuration needs no store for them, though
 * the store still remembers its installation.
 */

import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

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
}

export interface StoredState {
  app?: StoredApp;
  /** The installation on the configured owner, once found or chosen. */
  installationId?: number;
  /** Signs the setup flow's `state`, so a callback can't be forged or replayed late. */
  stateSecret?: string;
}

export interface CredentialStore {
  load(): Promise<StoredState>;
  save(state: StoredState): Promise<void>;
}

/** Keeps state in this process only. For tests, and for apps passed in as configuration. */
export function memoryStore(initial: StoredState = {}): CredentialStore {
  let state: StoredState = { ...initial };
  return {
    load: async () => ({ ...state }),
    save: async (next) => {
      state = { ...next };
    },
  };
}

/**
 * Keeps state in a JSON file readable only by this process's user, written
 * atomically so a crash mid-write cannot leave half a private key behind. Put
 * it on a persistent volume. Anyone who can read the file can act as the app.
 */
export function fileStore(file: string): CredentialStore {
  return {
    async load() {
      try {
        return JSON.parse(await readFile(file, 'utf8')) as StoredState;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') return {};
        throw new Error(
          `could not read the GitHub App state at ${file}: ${err instanceof Error ? err.message : err}`,
        );
      }
    },
    async save(state) {
      await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
      const tmp = `${file}.${process.pid}.tmp`;
      await writeFile(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
      await chmod(tmp, 0o600);
      await rename(tmp, file);
    },
  };
}

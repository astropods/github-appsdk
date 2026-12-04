/**
 * Where the SDK keeps secrets: a created app's private key and client secret,
 * and the tokens of people who signed in. Secrets never go to disk in the
 * clear. The built-in file store encrypts the whole file with a key the caller
 * provides, and without that key the file can't be read. To keep secrets in a
 * database or a vault, implement `SecretStore`.
 */

import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { mkdir, open as openFile, readFile, rename, stat } from 'node:fs/promises';
import path from 'node:path';

/**
 * A key-value store for secret strings. An implementation must keep values
 * confidential at rest, and must apply calls in the order they were made.
 */
export interface SecretStore {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Keeps secrets in this process only, so they are gone on restart. */
export function memorySecretStore(initial: Record<string, string> = {}): SecretStore {
  const values = new Map(Object.entries(initial));
  return {
    get: async (key) => values.get(key),
    set: async (key, value) => {
      values.set(key, value);
    },
    delete: async (key) => {
      values.delete(key);
    },
  };
}

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const FORMAT = 1;
/** Binds the ciphertext to this format, so it can't be passed off as another. */
const AAD = Buffer.from('@astropods/github-appsdk/secret-store/v1');

/** A new random key for `encryptedFileStore`: 32 bytes, base64. Keep it as a secret. */
export const generateStoreKey = (): string => randomBytes(KEY_BYTES).toString('base64');

const KEY_HELP =
  'generate one with `npx @astropods/github-appsdk keygen` or `openssl rand -base64 32`, and keep it as a secret';

function parseKey(raw: string | undefined): Buffer {
  const text = raw?.trim() ?? '';
  if (!text) throw new Error(`encryptedFileStore needs a key: ${KEY_HELP}`);
  if (!/^[A-Za-z0-9+/_-]{43}=?$/.test(text)) {
    throw new Error(`the secret store key must be 32 bytes in base64: ${KEY_HELP}`);
  }
  const key = Buffer.from(text, 'base64');
  if (key.length !== KEY_BYTES) throw new Error(`the secret store key must be 32 bytes in base64: ${KEY_HELP}`);
  return key;
}

interface SealedFile {
  v: number;
  iv: string;
  tag: string;
  data: string;
}

function seal(key: Buffer, values: Map<string, string>): SealedFile {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(AAD);
  const plain = Buffer.from(JSON.stringify(Object.fromEntries(values)), 'utf8');
  const data = Buffer.concat([cipher.update(plain), cipher.final()]);
  plain.fill(0);
  return {
    v: FORMAT,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

function open(key: Buffer, file: string, text: string): Map<string, string> {
  let sealed: SealedFile;
  try {
    sealed = JSON.parse(text) as SealedFile;
  } catch {
    throw new Error(`${file} is not a github-appsdk secret store`);
  }
  if (sealed?.v !== FORMAT || !sealed.iv || !sealed.tag || typeof sealed.data !== 'string') {
    throw new Error(`${file} is not a github-appsdk secret store, or was written by a newer version`);
  }
  const iv = Buffer.from(sealed.iv, 'base64');
  const tag = Buffer.from(sealed.tag, 'base64');
  let plain: Buffer;
  try {
    // A full 16-byte tag and a 12-byte IV only. GCM would otherwise accept a
    // tag cut to 4 bytes, making a forged file 2^96 times easier to pass.
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new Error('bad iv or tag length');
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(AAD);
    decipher.setAuthTag(tag);
    plain = Buffer.concat([decipher.update(Buffer.from(sealed.data, 'base64')), decipher.final()]);
  } catch {
    throw new Error(
      `could not decrypt ${file} with this key: the key is not the one it was written with, or the file was changed. ` +
        'It cannot be recovered without the original key. Restore that key, or delete the file and set up again.',
    );
  }
  return new Map(Object.entries(JSON.parse(plain.toString('utf8')) as Record<string, string>));
}

/**
 * Refuses a directory any user may write to, like /tmp: anyone there could
 * replace the store between writes. Group-writable is allowed, since mounted
 * volumes often are. Skipped where the platform has no POSIX modes.
 */
async function refuseSharedDir(dir: string): Promise<void> {
  if (process.platform === 'win32') return;
  const info = await stat(dir);
  if (info.mode & 0o002) {
    throw new Error(`the secret store's directory ${dir} is writable by any user: use a private directory`);
  }
}

/** Flushes a directory's entries, so a rename in it survives a crash. Not every platform can. */
async function syncDir(dir: string): Promise<void> {
  let handle: Awaited<ReturnType<typeof openFile>> | undefined;
  try {
    handle = await openFile(dir, 'r');
    await handle.sync();
  } catch {
    // Windows can't open a directory to sync it; the rename is still atomic there.
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export interface EncryptedFileStoreOptions {
  /** Where the store is kept. Put it on a persistent volume. */
  file: string;
  /** 32 bytes in base64, from `generateStoreKey()`. Lose it and the file can't be read. */
  key: string;
}

/**
 * Keeps secrets in one file encrypted with AES-256-GCM. The file is written
 * atomically with mode 0600, and every write uses a fresh IV. A directory the
 * store creates gets mode 0700; an existing one is used as it is, unless any
 * user may write to it, which the store refuses. One process should own the
 * file: writes from this store are applied in order, but two processes
 * writing the same file would overwrite each other.
 */
export function encryptedFileStore(opts: EncryptedFileStoreOptions): SecretStore {
  const key = parseKey(opts.key);
  const { file } = opts;
  let values: Map<string, string> | null = null;
  let queue: Promise<unknown> = Promise.resolve();

  /** Runs calls one at a time, so a read never sees half a write. */
  function serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = queue.then(fn, fn);
    queue = run.catch(() => undefined);
    return run;
  }

  async function load(): Promise<Map<string, string>> {
    if (values) return values;
    let text: string;
    try {
      text = await readFile(file, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new Error(`could not read the secret store at ${file}: ${err instanceof Error ? err.message : err}`);
      }
      values = new Map();
      return values;
    }
    values = open(key, file, text);
    return values;
  }

  async function write(next: Map<string, string>): Promise<void> {
    const dir = path.dirname(file);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await refuseSharedDir(dir);
    // A name nobody can guess, created exclusively: 'wx' fails on any file or
    // symlink already there, so another local user can't plant one to have
    // this write clobber a file of theirs choosing.
    const tmp = `${file}.${randomBytes(12).toString('hex')}.tmp`;
    // Flush the new file to disk before it replaces the old one, and the
    // directory after, so a crash can't leave a truncated store: unlike plain
    // JSON, a damaged ciphertext can't be repaired by hand.
    const handle = await openFile(tmp, 'wx', 0o600);
    try {
      await handle.chmod(0o600);
      await handle.writeFile(JSON.stringify(seal(key, next)));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tmp, file);
    await syncDir(path.dirname(file));
    values = next;
  }

  return {
    get: (k) => serial(async () => (await load()).get(k)),
    set: (k, v) =>
      serial(async () => {
        const next = new Map(await load());
        next.set(k, v);
        await write(next);
      }),
    delete: (k) =>
      serial(async () => {
        const current = await load();
        if (!current.has(k)) return;
        const next = new Map(current);
        next.delete(k);
        await write(next);
      }),
  };
}

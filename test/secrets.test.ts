import { describe, expect, test } from 'bun:test';
import { chmod, mkdtemp, readFile, readdir, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { encryptedFileStore, generateStoreKey, memorySecretStore } from '../src';

const tempFile = async () => path.join(await mkdtemp(path.join(tmpdir(), 'appsdk-')), 'nested', 'secrets.json');

describe('memorySecretStore', () => {
  test('gets, sets and deletes', async () => {
    const store = memorySecretStore({ a: '1' });
    expect(await store.get('a')).toBe('1');
    await store.set('b', '2');
    await store.delete('a');
    expect(await store.get('a')).toBeUndefined();
    expect(await store.get('b')).toBe('2');
  });
});

describe('encryptedFileStore', () => {
  test('round-trips across instances, in a file only its owner can read', async () => {
    const file = await tempFile();
    const key = generateStoreKey();
    const store = encryptedFileStore({ file, key });

    expect(await store.get('x')).toBeUndefined();
    await store.set('x', 'ghs_supersecret');
    await store.set('y', 'two');
    await store.delete('y');

    const again = encryptedFileStore({ file, key });
    expect(await again.get('x')).toBe('ghs_supersecret');
    expect(await again.get('y')).toBeUndefined();
    expect((await stat(file)).mode & 0o777).toBe(0o600);
    expect((await stat(path.dirname(file))).mode & 0o777).toBe(0o700);
  });

  test('never writes a key or a value in the clear', async () => {
    const file = await tempFile();
    const store = encryptedFileStore({ file, key: generateStoreKey() });
    await store.set('user:U123', 'ghu_supersecret');
    const text = await readFile(file, 'utf8');
    expect(text).not.toContain('ghu_supersecret');
    expect(text).not.toContain('U123');
    expect(Object.keys(JSON.parse(text)).sort()).toEqual(['data', 'iv', 'tag', 'v']);
  });

  test('a fresh IV on every write', async () => {
    const file = await tempFile();
    const store = encryptedFileStore({ file, key: generateStoreKey() });
    await store.set('a', '1');
    const first = JSON.parse(await readFile(file, 'utf8')).iv;
    await store.set('a', '1');
    expect(JSON.parse(await readFile(file, 'utf8')).iv).not.toBe(first);
  });

  test('another key cannot read it, and says the store is unrecoverable', async () => {
    const file = await tempFile();
    await encryptedFileStore({ file, key: generateStoreKey() }).set('a', '1');
    const wrong = encryptedFileStore({ file, key: generateStoreKey() });
    await expect(wrong.get('a')).rejects.toThrow(/cannot be recovered without the original key/);
  });

  test('a truncated tag or an IV of another length is refused', async () => {
    const file = await tempFile();
    const key = generateStoreKey();
    await encryptedFileStore({ file, key }).set('a', '1');
    const sealed = JSON.parse(await readFile(file, 'utf8'));

    // GCM checks a shortened tag against the start of the real one, so a
    // 4-byte tag would otherwise pass.
    const shortTag = Buffer.from(sealed.tag, 'base64').subarray(0, 4).toString('base64');
    await writeFile(file, JSON.stringify({ ...sealed, tag: shortTag }));
    await expect(encryptedFileStore({ file, key }).get('a')).rejects.toThrow(/could not decrypt/);

    await writeFile(file, JSON.stringify({ ...sealed, iv: Buffer.alloc(1).toString('base64') }));
    await expect(encryptedFileStore({ file, key }).get('a')).rejects.toThrow(/could not decrypt/);

    await writeFile(file, JSON.stringify(sealed));
    expect(await encryptedFileStore({ file, key }).get('a')).toBe('1');
  });

  test('a changed file is refused, not half read', async () => {
    const file = await tempFile();
    const key = generateStoreKey();
    await encryptedFileStore({ file, key }).set('a', '1');
    const sealed = JSON.parse(await readFile(file, 'utf8'));
    const data = Buffer.from(sealed.data, 'base64');
    data[0] = (data[0] ?? 0) ^ 1;
    await writeFile(file, JSON.stringify({ ...sealed, data: data.toString('base64') }));
    await expect(encryptedFileStore({ file, key }).get('a')).rejects.toThrow(/could not decrypt/);
  });

  test('refuses a plaintext file', async () => {
    const file = await tempFile();
    await encryptedFileStore({ file, key: generateStoreKey() }).set('a', '1');
    await writeFile(file, JSON.stringify({ app: { privateKey: 'x' } }));
    await expect(encryptedFileStore({ file, key: generateStoreKey() }).get('a')).rejects.toThrow(
      /not a github-appsdk secret store/,
    );
  });

  test('needs a 32-byte base64 key, and never echoes it', () => {
    expect(() => encryptedFileStore({ file: 'x', key: '' })).toThrow(/needs a key/);
    expect(() => encryptedFileStore({ file: 'x', key: 'too-short-secret' })).toThrow(/32 bytes/);
    try {
      encryptedFileStore({ file: 'x', key: 'too-short-secret' });
    } catch (err) {
      expect(String(err)).not.toContain('too-short-secret');
    }
    // openssl rand -base64 32 and base64url both work.
    const key = generateStoreKey();
    expect(() => encryptedFileStore({ file: 'x', key })).not.toThrow();
    expect(() =>
      encryptedFileStore({ file: 'x', key: Buffer.from(key, 'base64').toString('base64url') }),
    ).not.toThrow();
  });

  test('concurrent writes all land', async () => {
    const file = await tempFile();
    const key = generateStoreKey();
    const store = encryptedFileStore({ file, key });
    await Promise.all(Array.from({ length: 20 }, (_, i) => store.set(`k${i}`, String(i))));
    const again = encryptedFileStore({ file, key });
    for (let i = 0; i < 20; i++) expect(await again.get(`k${i}`)).toBe(String(i));
  });
});

describe('encryptedFileStore writes', () => {
  test('refuse a directory any user may write to', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'appsdk-shared-'));
    await chmod(dir, 0o777);
    const store = encryptedFileStore({ file: path.join(dir, 'secrets.json'), key: generateStoreKey() });
    await expect(store.set('a', '1')).rejects.toThrow(/writable by any user/);
  });

  test('leave no temp file behind, and use a fresh name each write', async () => {
    const file = await tempFile();
    const store = encryptedFileStore({ file, key: generateStoreKey() });
    await store.set('a', '1');
    await store.set('b', '2');
    expect(await readdir(path.dirname(file))).toEqual([path.basename(file)]);
  });

  test("don't follow a symlink planted at an old predictable temp name", async () => {
    const file = await tempFile();
    const store = encryptedFileStore({ file, key: generateStoreKey() });
    await store.set('a', '1');
    const victim = path.join(path.dirname(file), 'victim.txt');
    await writeFile(victim, 'untouched');
    await symlink(victim, `${file}.${process.pid}.tmp`);
    await store.set('b', '2');
    expect(await readFile(victim, 'utf8')).toBe('untouched');
  });
});

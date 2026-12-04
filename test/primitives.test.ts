import { describe, expect, test } from 'bun:test';
import { createVerify } from 'node:crypto';
import { mkdtemp, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { appJwt, buildManifest, fileStore, normalizePrivateKey } from '../src';
import { signState, verifyState } from '../src/state';
import { keys } from './helpers';

const decode = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

describe('appJwt', () => {
  test('signs an RS256 JWT issued by the app, backdated and under ten minutes', () => {
    const jwt = appJwt('123', keys.privateKey, 1_000_000);
    const [h, p, sig] = jwt.split('.');

    expect(decode(h)).toEqual({ alg: 'RS256', typ: 'JWT' });
    expect(decode(p)).toEqual({ iss: '123', iat: 1_000_000 - 60, exp: 1_000_000 + 540 });
    const verifier = createVerify('RSA-SHA256');
    verifier.update(`${h}.${p}`);
    expect(verifier.verify(keys.publicKey, Buffer.from(sig, 'base64url'))).toBe(true);
  });
});

describe('normalizePrivateKey', () => {
  test('accepts a key with literal \\n escapes and quotes, as env vars mangle it', () => {
    const mangled = `"${keys.privateKey.trim().replace(/\n/g, '\\n')}"`;
    expect(normalizePrivateKey(mangled)).toBe(`${keys.privateKey.trim()}\n`);
  });

  test('accepts Windows line endings', () => {
    expect(normalizePrivateKey(keys.privateKey.replace(/\n/g, '\r\n'))).toBe(`${keys.privateKey.trim()}\n`);
  });

  test('refuses something that is not a PEM private key', () => {
    expect(() => normalizePrivateKey('not a key')).toThrow('not a PEM private key');
    expect(() => normalizePrivateKey(keys.publicKey)).toThrow('not a PEM private key');
  });

  test('refuses a PEM whose body is corrupt', () => {
    expect(() => normalizePrivateKey('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----')).toThrow(
      'could not be read',
    );
  });
});

describe('setup state', () => {
  test('verifies a state it signed, until it expires an hour later', () => {
    const state = signState('s3cret', 0);
    expect(verifyState('s3cret', state, 60 * 60 * 1000)).toBe(true);
    expect(verifyState('s3cret', state, 60 * 60 * 1000 + 1)).toBe(false);
  });

  test('rejects another secret, a tampered state, and junk', () => {
    const state = signState('s3cret', 0);
    expect(verifyState('other', state, 0)).toBe(false);
    expect(verifyState('s3cret', `x${state}`, 0)).toBe(false);
    expect(verifyState('s3cret', `${state}.extra`, 0)).toBe(false);
    expect(verifyState('s3cret', null, 0)).toBe(false);
    expect(verifyState('s3cret', 'nodot', 0)).toBe(false);
  });
});

describe('buildManifest', () => {
  const urls = { homeUrl: 'https://a.example', redirectUrl: 'https://a.example/cb', setupUrl: 'https://a.example/in' };

  test('asks for metadata read plus the given permissions, private, with no webhook', () => {
    const m = buildManifest({ name: 'foreman', permissions: { issues: 'write' } }, urls);

    expect(m).toMatchObject({
      name: 'foreman',
      url: 'https://a.example',
      redirect_url: 'https://a.example/cb',
      setup_url: 'https://a.example/in',
      setup_on_update: true,
      public: false,
      default_permissions: { metadata: 'read', issues: 'write' },
      default_events: [],
      hook_attributes: { active: false },
    });
  });

  test('needs a webhook URL when it subscribes to events', () => {
    expect(() => buildManifest({ name: 'x', permissions: {}, events: ['issues'] }, urls)).toThrow('webhookUrl');
    const m = buildManifest({ name: 'x', permissions: {}, events: ['issues'], webhookUrl: 'https://a.example/hook' }, urls);
    expect(m.hook_attributes).toEqual({ url: 'https://a.example/hook', active: true });
  });
});

describe('fileStore', () => {
  test('round-trips state in a file only its owner can read, and starts empty', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'appsdk-'));
    const file = path.join(dir, 'nested', 'github-app.json');
    const store = fileStore(file);

    expect(await store.load()).toEqual({});
    await store.save({ installationId: 7, stateSecret: 'x' });
    expect(await store.load()).toEqual({ installationId: 7, stateSecret: 'x' });
    expect((await stat(file)).mode & 0o777).toBe(0o600);
  });
});

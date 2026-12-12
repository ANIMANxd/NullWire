import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex } from '../../crypto/bytes';
import { initSodium } from '../../crypto/sodium';
import { KeyVault, MemoryKeyVaultStore, type KeyringHook } from '../keyVault';

beforeAll(async () => {
  await initSodium();
});

describe('KeyVault passwordless (non-extractable AES-GCM)', () => {
  it('wraps the master key, locks, and unlocks to the same key', async () => {
    const store = new MemoryKeyVaultStore();
    const vault = await KeyVault.create({ store });
    const original = bytesToHex(vault.getMasterKey());
    expect(original).toHaveLength(64);

    const wrapKey = await store.getCryptoKey();
    expect(wrapKey).not.toBeNull();
    expect(wrapKey?.extractable).toBe(false);
    expect(wrapKey?.usages).toContain('encrypt');

    vault.lock();
    expect(vault.isUnlocked()).toBe(false);
    expect(() => vault.getMasterKey()).toThrowError();

    const reopened = KeyVault.open({ store });
    await reopened.unlockPasswordless();
    expect(bytesToHex(reopened.getMasterKey())).toBe(original);
    reopened.lock();
  });
});

describe('KeyVault passphrase and PIN', () => {
  it('passphrase unlock succeeds; wrong passphrase fails', async () => {
    const store = new MemoryKeyVaultStore();
    const created = await KeyVault.create({ store, passphrase: 'correct horse battery staple' });
    const original = bytesToHex(created.getMasterKey());
    created.lock();

    const vault = KeyVault.open({ store });
    await expect(vault.unlockWithPassphrase('wrong passphrase')).rejects.toThrowError(
      'keyvault: incorrect passphrase',
    );
    expect(vault.isUnlocked()).toBe(false);
    await vault.unlockWithPassphrase('correct horse battery staple');
    expect(bytesToHex(vault.getMasterKey())).toBe(original);
    vault.lock();
  });

  it('PIN unlock uses the same stretched wrap', async () => {
    const store = new MemoryKeyVaultStore();
    const created = await KeyVault.create({ store });
    const original = bytesToHex(created.getMasterKey());
    await created.setupPassphrase('135790');
    created.lock();

    const vault = KeyVault.open({ store });
    await expect(vault.unlockWithPin('000000')).rejects.toThrowError('keyvault: incorrect passphrase');
    await vault.unlockWithPin('135790');
    expect(bytesToHex(vault.getMasterKey())).toBe(original);
    vault.lock();
  });
});

describe('KeyVault keyring hook (Tauri)', () => {
  it('stores/loads via hook instead of the wrapped-key store', async () => {
    const ring = new Map<string, Uint8Array>();
    const hook: KeyringHook = {
      async loadMasterKey(id) {
        return ring.get(id)?.slice() ?? null;
      },
      async storeMasterKey(id, key) {
        ring.set(id, key.slice());
      },
    };
    const created = await KeyVault.create({ store: new MemoryKeyVaultStore(), keyringHook: hook });
    const original = bytesToHex(created.getMasterKey());
    expect(ring.size).toBe(1);
    created.lock();

    // Fresh empty wrap-store: only the hook can supply the key.
    const reopened = KeyVault.open({ store: new MemoryKeyVaultStore(), keyringHook: hook });
    await reopened.unlockPasswordless();
    expect(bytesToHex(reopened.getMasterKey())).toBe(original);
    reopened.lock();
  });
});

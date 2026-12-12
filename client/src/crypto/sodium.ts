/**
 * libsodium (sumo build) initialisation singleton.
 *
 * `libsodium-wrappers-sumo` loads its WASM module asynchronously via the
 * `ready` promise. Every public crypto operation in this package awaits
 * {@link initSodium} (cached after the first call) and then performs only
 * synchronous libsodium calls, so the same code runs unchanged in the
 * vault Web Worker and in Vitest (Node). This module is the only place
 * that imports libsodium directly.
 */

import sodium from 'libsodium-wrappers-sumo';

/** The libsodium (sumo) module type after initialisation. */
export type Sodium = typeof sodium;

let readyPromise: Promise<Sodium> | null = null;

/**
 * Initialise libsodium (idempotent) and resolve with the ready module.
 * Safe to call concurrently; subsequent calls return the same promise.
 */
export function initSodium(): Promise<Sodium> {
  if (readyPromise === null) {
    readyPromise = sodium.ready.then(() => sodium);
  }
  return readyPromise;
}

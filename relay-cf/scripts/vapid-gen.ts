/**
 * Generate a fresh P-256 VAPID keypair (WebCrypto only, no external
 * tool needed):
 *
 *   pnpm --filter relay-cf vapid-gen
 *
 * Prints NULLWIRE_VAPID_PUBLIC_KEY= / NULLWIRE_VAPID_PRIVATE_KEY= env
 * lines (same shape as `nullwire-relay vapid-gen`). Store the private
 * key only in your secret manager (`wrangler secret put`).
 */
import { generateVapidKeys } from '../src/push';

const keys = await generateVapidKeys();
process.stdout.write(`NULLWIRE_VAPID_PUBLIC_KEY=${keys.publicKey}\n`);
process.stdout.write(`NULLWIRE_VAPID_PRIVATE_KEY=${keys.privateKey}\n`);

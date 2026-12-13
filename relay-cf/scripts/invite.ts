/**
 * Mint a single-use invite token (byte-identical to
 * `nullwire-relay invite` from the Go relay):
 *
 *   pnpm --filter relay-cf invite --ttl 24h
 *
 * Requires NULLWIRE_INVITE_SECRET in the environment (the same secret
 * the relay runs with). Prints only the 64-char hex token to stdout.
 */
import { bytesToHex, mintInvite } from '../src/auth';

/** Parse Go-style durations: compound `<number><unit>` groups (ns/us/ms/s/m/h), or plain seconds. */
function parseTtlSeconds(raw: string): number {
  const trimmed = raw.trim();
  if (/^\d+$/.test(trimmed)) return Number.parseInt(trimmed, 10);
  const pattern = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g;
  let total = 0;
  let matched = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(trimmed)) !== null) {
    matched += match[0].length;
    const value = Number.parseFloat(match[1] as string);
    const unit = match[2] as string;
    const factor = unit === 'h' ? 3600 : unit === 'm' ? 60 : unit === 's' ? 1 : unit === 'ms' ? 0.001 : unit === 'us' || unit === 'µs' ? 0.000001 : 0.000000001;
    total += value * factor;
  }
  if (matched !== trimmed.length) throw new Error(`invalid ttl: ${raw}`);
  return Math.trunc(total);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let ttlRaw = '24h';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--ttl') {
      ttlRaw = args[i + 1] ?? '';
      i++;
    } else if (arg.startsWith('--ttl=')) {
      ttlRaw = arg.slice('--ttl='.length);
    } else if (arg === '--help' || arg === '-h') {
      process.stderr.write('usage: invite [--ttl <duration>]   (e.g. --ttl 24h)\n');
      return;
    } else {
      process.stderr.write(`invite: unknown argument ${arg}\n`);
      process.exitCode = 2;
      return;
    }
  }
  const secret = process.env.NULLWIRE_INVITE_SECRET ?? '';
  if (secret.length === 0) {
    process.stderr.write('invite: NULLWIRE_INVITE_SECRET is not set\n');
    process.exitCode = 1;
    return;
  }
  let ttlSec: number;
  try {
    ttlSec = parseTtlSeconds(ttlRaw);
  } catch {
    process.stderr.write(`invite: invalid --ttl value: ${ttlRaw}\n`);
    process.exitCode = 2;
    return;
  }
  if (ttlSec <= 0) {
    process.stderr.write('invite: ttl must be positive\n');
    process.exitCode = 2;
    return;
  }
  const token = await mintInvite(secret, ttlSec);
  process.stdout.write(`${bytesToHex(token)}\n`);
}

await main();

/**
 * Vitest runtime stub for the `cloudflare:workers` module (aliased in
 * vitest.config.ts). Typechecking uses the real @cloudflare/workers-types;
 * only the runtime base class is substituted so relay.ts can instantiate
 * under Node without the Workers runtime.
 */
export class DurableObject<Env = unknown> {
  protected ctx: unknown;
  protected env: Env;

  constructor(ctx: unknown, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }
}

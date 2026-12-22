/**
 * Deno Deploy zero-config HTTPS entrypoint for x402 Bounty Shield v0.5.1.
 * Reuses the exact Web-Standard fetch() handler from ./worker.js.
 */
import worker from "./worker.js";

Deno.serve((request: Request) => {
  const env = typeof Deno !== "undefined" && Deno.env ? Deno.env.toObject() : {};
  return worker.fetch(request, env);
});

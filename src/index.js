import { WorkerEntrypoint } from "cloudflare:workers";
import service from "./service.js";

// The default public HTTP entrypoint never runs security checks, even if somebody
// accidentally enables workers.dev. Only a named service binding can use them.
export class SecurityService extends WorkerEntrypoint {
  async fetch(request) {
    return service.fetch(request, this.env);
  }
}

export default {
  async fetch() {
    return new Response(null, { status: 404, headers: { "Cache-Control": "no-store" } });
  },
  async scheduled(event, env) {
    return service.scheduled(event, env);
  }
};

// Serves the release files (release.json, installers, archives, data) next to the website.
// Routes send only /oss/* and the download host here; STRIP_PREFIX makes /oss/x and /x the same file.
// Anything that is not one of our files goes on to the website unchanged.
import { assetPath, cacheControl } from "./logic.js";

export default {
  async fetch(request, env) {
    if (request.method === "GET" || request.method === "HEAD") {
      const url = new URL(request.url);
      const path = assetPath(url.pathname, env.STRIP_PREFIX || "");
      if (path) {
        const res = await env.ASSETS.fetch(new Request(new URL(path, url), request));
        if (res.status !== 404) {
          const out = new Response(res.body, res);
          out.headers.set("Cache-Control", cacheControl(path));
          return out;
        }
      }
    }
    return fetch(request); // not ours: the website (Pages) answers
  },
};

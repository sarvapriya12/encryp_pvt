// Pure helpers of the edge Worker (no Cloudflare APIs, so test.mjs can run them in Node).

// The file a request asks for, or null when the request is not for a release file
// (the page itself, an empty path, anything odd): then the website answers.
export function assetPath(pathname, prefix) {
  let p = pathname;
  if (prefix && (p === prefix || p.startsWith(prefix + "/"))) p = p.slice(prefix.length);
  if (p === "" || p === "/" || p === "/index.html") return null;
  if (p.includes("//") || p.split("/").includes("..")) return null;
  return p;
}

// Versioned data bundles never change; everything else is revalidated on each use.
export function cacheControl(path) {
  if (/^\/data\/knowledge-[^/]+\.json$/.test(path)) return "public, max-age=31536000, immutable";
  return "no-cache";
}

// Serves the pages, which are part of the Worker itself: nothing to fetch.

import site from "./dist/site.json";

export function respond(request, { files, headers }) {
  const url = new URL(request.url);
  if (request.method !== "GET" && request.method !== "HEAD")
    return new Response(null, { status: 405, headers: { ...headers, Allow: "GET, HEAD" } });
  const redirect = (to) => new Response(null, { status: 301, headers: { ...headers, Location: to } });
  if (url.protocol === "http:" && url.hostname.endsWith("ordns.org")) {
    url.protocol = "https:";
    return redirect(url.href);
  }
  const path = url.pathname.slice(1);
  const has = (name) => Object.hasOwn(files, name);
  if (has(`${path}/index.html`) && path) return redirect(`/${path}/${url.search}`);
  let name = path === "" || path.endsWith("/") ? `${path}index.html` : `${path}.html`;
  let status = 200;
  if (path.endsWith(".txt") || path.endsWith(".xml")) name = path;
  if (!has(name) || name.endsWith("404.html")) {
    status = 404;
    const language = `${path.split("/")[0]}/404.html`;
    name = has(language) ? language : "404.html";
  }
  const { type, etag, body } = files[name];
  const h = { ...headers, "Content-Type": type, ETag: etag };
  // The edge turns the tag into a weak one when it compresses.
  const known = (request.headers.get("If-None-Match") ?? "").split(",").map((t) => t.trim().replace(/^W\//, ""));
  if (status === 200 && known.includes(etag)) return new Response(null, { status: 304, headers: h });
  return new Response(request.method === "HEAD" ? null : body, { status, headers: h });
}

export default { fetch: (request) => respond(request, site) };

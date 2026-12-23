// Turns content/ into dist/. No dependencies: `node build.mjs`.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { escape, inline, render } from "./markup.mjs";

const here = dirname(fileURLToPath(import.meta.url));

// The only style there is: what does not fit a phone scrolls by itself,
// instead of dragging the page along.
const STYLE = "pre,div{overflow-x:auto}code{overflow-wrap:anywhere}";

const json = (f) => {
  try {
    return JSON.parse(readFileSync(f, "utf8"));
  } catch (e) {
    throw Error(`${f}: ${e.message}`);
  }
};

function readLanguage(dir, id) {
  const at = join(dir, id);
  const optional = (f) => (existsSync(join(at, f)) ? json(join(at, f)) : {});
  const pages = join(at, "pages");
  const texts = {};
  for (const f of existsSync(pages) ? readdirSync(pages) : []) {
    if (!f.endsWith(".txt")) throw Error(`${id}: ${f} is not a .txt`);
    texts[f.slice(0, -4)] = readFileSync(join(pages, f), "utf8");
  }
  return {
    id,
    ...json(join(at, "language.json")),
    ui: optional("ui.json"),
    pages: optional("pages.json"),
    tables: optional("tables.json"),
    texts,
  };
}

/** Returns `{ files: Map(path -> content), warnings }`. */
export function build(content = join(here, "content"), site = json(join(here, "site.json"))) {
  const languages = readdirSync(content).map((id) => readLanguage(content, id));
  const base = languages.find((l) => l.id === site.default);
  if (!base) throw Error(`content/${site.default} is missing`);
  // The default language first, the others in alphabetical order.
  languages.sort((a, b) => (b === base) - (a === base) || a.id.localeCompare(b.id));
  const files = new Map();
  const warnings = [];

  // What the default language lacks is an error. What another one lacks
  // appears in the default language, and is reported.
  for (const kind of ["texts", "pages"])
    for (const p of site.pages) if (!base[kind][p]) throw Error(`${base.id}: no ${kind} for page ${p}`);
  for (const l of languages) {
    for (const kind of ["ui", "pages", "tables", "texts"]) {
      for (const k in l[kind]) if (!(k in base[kind])) throw Error(`${l.id}: unknown ${kind} entry ${k}`);
      for (const k in base[kind]) if (!(k in l[kind])) warnings.push(`${l.id}: ${kind} ${k} is not translated`);
    }
    for (const p in l.texts) if (!site.pages.includes(p)) throw Error(`${l.id}: ${p}.txt is not in site.json`);
  }

  const say = (l, k) => {
    const s = l.ui[k] ?? base.ui[k];
    if (s === undefined) throw Error(`ui.json lacks ${k}`);
    return escape(s);
  };
  const page = (l, p) => ({ ...base.pages[p], ...l.pages[p] });
  const path = (l, p) => (p === site.home ? `/${l.id}/` : `/${l.id}/${page(l, p).slug}`);
  const anchors = new Map();
  const wanted = [];

  const environment = (l, from) => ({
    link(target) {
      const m = target.match(/^page:([\w-]*)(?:#(.+))?$/);
      if (!m) {
        if (!/^https:\/\//.test(target)) throw Error(`invalid link: ${target}`);
        return target;
      }
      const to = m[1] || from;
      if (!site.pages.includes(to)) throw Error(`link to unknown page: ${to}`);
      if (m[2]) wanted.push([l.id, from, to, m[2]]);
      return (to === from && m[2] ? "" : path(l, to)) + (m[2] ? `#${m[2]}` : "");
    },
    table(name) {
      const t = l.tables[name] ?? base.tables[name];
      if (!t) throw Error(`unknown table: ${name}`);
      const row = (cells, tag) => {
        if (cells.length !== t.columns.length) throw Error(`table ${name}: ${cells.length} cells in a row`);
        return `<tr>${cells.map((c) => `<${tag}>${inline(String(c), this.link)}`).join("")}`;
      };
      const rows = [row(t.columns, "th"), ...t.rows.map((r) => row(r, "td"))];
      return `<div><table border="1"><caption>${inline(t.caption, this.link)}</caption>\n${rows.join("\n")}\n</table></div>`;
    },
  });

  const shell = (l, { title, description, canonical, alternates = [], body, index = true }) => `<!DOCTYPE html>
<html lang="${l.code}"${l.direction === "rtl" ? ' dir="rtl"' : ""}>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark">
<title>${escape(title)}</title>
${description ? `<meta name="description" content="${escape(description)}">\n` : ""}${index ? "" : '<meta name="robots" content="noindex">\n'}<link rel="icon" href="data:,">
${canonical ? `<link rel="canonical" href="${site.origin}${canonical}">\n` : ""}${alternates.map(([code, p]) => `<link rel="alternate" hreflang="${code}" href="${site.origin}${p}">\n`).join("")}<style>${STYLE}</style>
${body}
`;

  const urls = [];
  for (const l of languages) {
    for (const [i, p] of site.pages.entries()) {
      const meta = page(l, p);
      const translated = p in l.texts;
      let r;
      try {
        r = render(l.texts[p] ?? base.texts[p], environment(l, p));
      } catch (e) {
        throw Error(`${translated ? l.id : base.id}/pages/${p}.txt: ${e.message}`);
      }
      anchors.set(`${l.id} ${p}`, new Set(r.headings.map((h) => h.id)));
      const link = (q, extra = "") => `<a href="${path(l, q)}"${extra}>${escape(page(l, q).title)}</a>`;
      const others = languages.filter((o) => o !== l);
      const home = p === site.home;
      const neighbours = [
        i > 0 && `${say(l, "previous")}: ${link(site.pages[i - 1], ' rel="prev"')}`,
        i + 1 < site.pages.length && `${say(l, "next")}: ${link(site.pages[i + 1], ' rel="next"')}`,
      ].filter(Boolean);
      const contents = r.headings.filter((h) => h.level === 2);
      const list = (q) => `<li>${link(q)}: ${escape(page(l, q).description)}`;
      const main = translated || l === base ? "<main>" : `<main lang="${base.code}">`;
      const body = [
        `<header><p>${home ? "" : `${link(site.home)}\n`}${others.map((o) => `<a href="${path(o, p)}" hreflang="${o.code}" lang="${o.code}">${escape(o.name)}</a>`).join("\n")}</header>`,
        main,
        translated || l === base ? "" : `<p lang="${l.code}"><i>${say(l, "untranslated")}</i>`,
        `<h1>${escape(meta.title)}</h1>`,
        !home && contents.length > 2
          ? `<nav aria-label="${say(l, "contents")}"><ul>${contents.map((h) => `<li><a href="#${h.id}">${h.html.replace(/<\/?a\b[^>]*>/g, "")}</a>`).join("\n")}</ul></nav>`
          : "",
        r.html,
        home ? `<h2>${say(l, "pages")}</h2>\n<nav><ol>${site.pages.slice(1).map(list).join("\n")}</ol></nav>` : "",
        "</main>",
        `<hr>\n<footer>${home ? "" : `<nav><p>${neighbours.join("<br>\n")}</nav>\n`}<p>${say(l, "footer")}</footer>`,
      ];
      const alternates = [...languages.map((o) => [o.code, path(o, p)]), ["x-default", path(base, p)]];
      const html = shell(l, {
        title: home ? meta.title : `${meta.title} | ORDNS`,
        description: meta.description,
        // A page not yet translated is a copy of the original.
        canonical: path(translated ? l : base, p),
        alternates: languages.length > 1 ? alternates : [],
        body: body.filter(Boolean).join("\n"),
      });
      const file = home ? `${l.id}/index.html` : `${l.id}/${meta.slug}.html`;
      if (files.has(file)) throw Error(`${l.id}: two pages with slug ${meta.slug}`);
      files.set(file, html);
      if (home && l === base) files.set("index.html", html);
      if (translated) urls.push(path(l, p));
    }
    const missing = shell(l, {
      title: `${l.ui["missing-title"] ?? base.ui["missing-title"]} | ORDNS`,
      index: false,
      body: `<h1>${say(l, "missing-title")}</h1>\n<p>${say(l, "missing-text")}\n<p><a href="${path(l, site.home)}">${escape(page(l, site.home).title)}</a>`,
    });
    files.set(`${l.id}/404.html`, missing);
    if (l === base) files.set("404.html", missing);
  }
  for (const [l, from, to, id] of wanted)
    if (!anchors.get(`${l} ${to}`).has(id)) throw Error(`${l}/pages/${from}.txt: no heading #${id} in ${to}`);

  files.set("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${site.origin}/sitemap.xml\n`);
  files.set(
    "sitemap.xml",
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map((u) => `<url><loc>${site.origin}${u}</loc></url>`).join("\n")}\n</urlset>\n`,
  );
  const hash = (s) => createHash("sha256").update(s).digest("base64");
  const headers = {
    "Content-Security-Policy": `default-src 'none'; style-src 'sha256-${hash(STYLE)}'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
    "Cache-Control": "public, max-age=300, stale-while-revalidate=86400",
  };
  const types = { html: "text/html", txt: "text/plain", xml: "application/xml" };
  const served = {};
  for (const [name, body] of files)
    served[name] = { type: `${types[name.split(".").pop()]}; charset=utf-8`, etag: `"${hash(body).slice(0, 22)}"`, body };
  // What worker.mjs serves. The other files are the same pages, to look at.
  files.set("site.json", JSON.stringify({ headers, files: served }));
  return { files, warnings };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { files, warnings } = build();
  const dist = join(here, "dist");
  rmSync(dist, { recursive: true, force: true });
  for (const [name, data] of files) {
    mkdirSync(dirname(join(dist, name)), { recursive: true });
    writeFileSync(join(dist, name), data);
  }
  for (const w of warnings) console.warn(w);
  console.log(`${files.size} files in dist/`);
}

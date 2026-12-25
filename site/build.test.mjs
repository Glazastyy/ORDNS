import assert from "node:assert/strict";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { build } from "./build.mjs";
import { render } from "./markup.mjs";

const env = { link: (t) => t, table: (n) => `<table>${n}</table>` };
const html = (s) => render(s, env).html;

test("text format", () => {
  assert.equal(html("a <b>\nc\n\nd"), "<p>a &lt;b&gt; c\n<p>d");
  assert.equal(html("# Título à parte"), '<h2 id="titulo-a-parte">Título à parte</h2>');
  assert.equal(html("- um\n  dois\n- três"), "<ul><li>um dois\n<li>três</ul>");
  assert.equal(html("1. a\n2. b"), "<ol><li>a\n<li>b</ol>");
  assert.equal(html("x\n\n    a <\n\n      b\n\ny"), "<p>x\n<pre>a &lt;\n\n  b</pre>\n<p>y");
  assert.equal(html("`**a**` **b `c`** [d](e)"), '<p><code>**a**</code> <b>b <code>c</code></b> <a href="e">d</a>');
  assert.equal(html("a\n:: b\n\nc\n:: d").match(/<dl>/g).length, 1);
  for (const bad of ["{tabel:x}", "- a\nb", "# a\nb", "# a\n\n# a"]) assert.throws(() => html(bad), bad);
});

const { files, warnings } = build();
const pages = [...files].filter(([f]) => f.endsWith(".html"));

test("the site is complete, light and free of scripts", () => {
  assert.deepEqual(warnings.filter((w) => w.startsWith("pt:")), []);
  for (const [name, page] of pages) {
    assert.ok(!/<script|<img|<iframe|\son\w+=|\sstyle=/i.test(page), name);
    assert.ok(!/\*\*|\]\(|\{table|undefined|page:/.test(page), `${name} has markup left over`);
    assert.ok(gzipSync(page).length < 14_000, `${name} does not fit the first round trip`);
    for (const m of page.matchAll(/href="(\/[^"#]*)/g)) {
      const at = m[1].endsWith("/") ? `${m[1]}index.html` : `${m[1]}.html`;
      assert.ok(files.has(at.slice(1)), `${name}: broken link ${m[1]}`);
    }
  }
  const tables = JSON.parse(readFileSync(new URL("content/pt/tables.json", import.meta.url)));
  const source = pages.map(([, p]) => p).join("");
  for (const [k, t] of Object.entries(tables))
    assert.ok(source.includes(`<caption>${t.caption.split("`")[0]}`), `table ${k} is not used`);
});

test("the worker", async () => {
  // Node wants an attribute that says it is JSON; Wrangler does not need it.
  const code = readFileSync(new URL("worker.mjs", import.meta.url), "utf8").replace(/^import .*$/m, "const site = {};");
  const { respond } = await import(`data:text/javascript;base64,${Buffer.from(code).toString("base64")}`);
  const site = JSON.parse(files.get("site.json"));
  const ask = (path, init) => respond(new Request(path.startsWith("/") ? `https://ordns.org${path}` : path, init), site);
  const why = ask("/pt/por-que?x");
  assert.equal(await why.text(), files.get("pt/por-que.html"));
  assert.match(why.headers.get("Content-Security-Policy"), /default-src 'none'/);
  const again = { headers: { "If-None-Match": `W/${why.headers.get("ETag")}` } };
  assert.equal(ask("/pt/por-que", again).status, 304);
  for (const ok of ["/", "/pt/", "/robots.txt", "/sitemap.xml"]) assert.equal(ask(ok).status, 200, ok);
  for (const no of ["/x", "/pt/x", "/pt/404", "/site.json", "/__proto__", "/constructor", "//x"])
    assert.equal(ask(no).status, 404, no);
  assert.equal(ask("/pt").headers.get("Location"), "/pt/");
  assert.equal(ask("http://www.ordns.org/pt/a?b").headers.get("Location"), "https://www.ordns.org/pt/a?b");
  assert.equal(ask("/", { method: "POST" }).status, 405);
  assert.equal(await ask("/", { method: "HEAD" }).text(), "");
});

test("another language, partly translated", () => {
  const dir = mkdtempSync(join(tmpdir(), "ordns-site-"));
  try {
    cpSync(new URL("content", import.meta.url), dir, { recursive: true });
    mkdirSync(join(dir, "ar/pages"), { recursive: true });
    const put = (f, s) => writeFileSync(join(dir, "ar", f), typeof s === "string" ? s : JSON.stringify(s));
    put("language.json", { code: "ar", name: "العربية", direction: "rtl" });
    put("pages.json", { "por-que": { slug: "why", title: "لماذا" } });
    put("pages/por-que.txt", "نص [x](page:para-que)");
    const { files, warnings } = build(dir);
    const why = files.get("ar/why.html");
    assert.match(why, /<html lang="ar" dir="rtl">/);
    assert.match(why, /canonical" href="https:\/\/ordns.org\/ar\/why"/);
    assert.match(why, /hreflang="pt-BR" href="https:\/\/ordns.org\/pt\/por-que"/);
    assert.match(files.get("pt/por-que.html"), /<a href="\/ar\/why" hreflang="ar"/);
    // Not translated: the original, marked as such and not indexed twice.
    const rest = files.get("ar/applications.html");
    assert.match(rest, /<main lang="en">/);
    assert.match(rest, /canonical" href="https:\/\/ordns.org\/en\/applications"/);
    assert.ok(!files.get("sitemap.xml").includes("/ar/applications"));
    assert.ok(warnings.includes("ar: texts para-que is not translated"));

    put("pages/por-que.txt", "[x](page:nada)");
    assert.throws(() => build(dir), /ar\/pages\/por-que\.txt: link to unknown page/);
    put("pages/por-que.txt", "[x](page:para-que#nada)");
    assert.throws(() => build(dir), /no heading #nada/);
    put("pages/por-que.txt", "ok");
    put("ui.json", { nexxt: "x" });
    assert.throws(() => build(dir), /unknown ui entry nexxt/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

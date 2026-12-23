// The small text format of content/<language>/pages/*.txt. See README.md.

export const escape = (s) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export const anchor = (s) =>
  s
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, "-")
    .replace(/^-|-$/g, "");

/** `link(target)` turns a link target into a URL, or throws. */
export function inline(text, link) {
  const token = /`([^`]+)`|\*\*(.+?)\*\*|\[([^\]]+)\]\(([^)\s]+)\)/g;
  let out = "";
  let at = 0;
  for (const m of text.matchAll(token)) {
    out += escape(text.slice(at, m.index));
    at = m.index + m[0].length;
    if (m[1] !== undefined) out += `<code>${escape(m[1])}</code>`;
    else if (m[2] !== undefined) out += `<b>${inline(m[2], link)}</b>`;
    else out += `<a href="${escape(link(m[4]))}">${inline(m[3], link)}</a>`;
  }
  return out + escape(text.slice(at));
}

const ITEM = /^(-|\d+\.) (.*)$/;

/** Blocks are separated by blank lines, except that code may contain them. */
function split(source) {
  const blocks = [];
  for (const b of source.replace(/\r/g, "").split(/\n[ \t]*(?=\n)/)) {
    const block = b.replace(/^\n+|\s+$/g, "");
    const last = blocks.length - 1;
    if (!block) {
      if (last >= 0) blocks[last].gap++;
    } else if (block.startsWith("    ") && blocks[last]?.text.startsWith("    ")) {
      blocks[last].text += "\n".repeat(blocks[last].gap + 2) + block;
      blocks[last].gap = 0;
    } else {
      blocks.push({ text: block, gap: 0 });
    }
  }
  return blocks.map((b) => b.text);
}

/**
 * Returns the HTML of a text and its headings.
 * `env.link` resolves links; `env.table` renders a table by name.
 */
export function render(source, env) {
  const text = (s) => inline(s.replace(/\s*\n\s*/g, " ").trim(), env.link);
  const headings = [];
  const html = [];
  for (const block of split(source)) {
    const heading = block.match(/^(#{1,2}) (.+)$/);
    if (block.startsWith("#") && !heading) throw Error(`a heading needs a line of its own: ${block}`);
    if (heading) {
      const id = anchor(heading[2]);
      if (headings.some((h) => h.id === id)) throw Error(`repeated heading: ${heading[2]}`);
      const level = heading[1].length + 1;
      headings.push({ id, level, html: text(heading[2]) });
      html.push(`<h${level} id="${id}">${text(heading[2])}</h${level}>`);
    } else if (block.startsWith("    ")) {
      const code = block.split("\n").map((l) => l.replace(/^ {4}/, ""));
      html.push(`<pre>${escape(code.join("\n"))}</pre>`);
    } else if (/^\{table:[\w-]+\}$/.test(block)) {
      html.push(env.table(block.slice(7, -1)));
    } else if (/^\{/.test(block)) {
      throw Error(`unknown directive: ${block}`);
    } else if (ITEM.test(block.split("\n")[0])) {
      const items = [];
      for (const line of block.split("\n")) {
        const m = line.match(ITEM);
        if (m) items.push(m[2]);
        else if (line.startsWith("  ")) items.push(`${items.pop()}\n${line}`);
        else throw Error(`continuation of a list item must be indented: ${line}`);
      }
      const tag = block.startsWith("-") ? "ul" : "ol";
      html.push(`<${tag}>${items.map((i) => `<li>${text(i)}`).join("\n")}</${tag}>`);
    } else if (block.includes("\n:: ") && !block.startsWith("::")) {
      const [term, ...rest] = block.split("\n:: ");
      html.push(`<dl><dt id="${anchor(term)}"><b>${text(term)}</b><dd>${rest.map(text).join("<dd>")}</dl>`);
    } else {
      html.push(`<p>${text(block)}`);
    }
  }
  return { html: html.join("\n").replaceAll("</dl>\n<dl>", "\n"), headings };
}

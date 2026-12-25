// Refuses the constructions listed in ESTILO.md.

import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const RULES = {
  pt: [
    /\bnão (é|são|se trata de) [^.;:]{1,60}[,:;] (é|são|mas)\b/i,
    /\bnão (só|apenas|somente)\b[^.]{1,120}\b(mas|como) (também|sim)\b/i,
    /\b(em vez de apenas|mais do que (um|uma)|muito além)\b/i,
    /\b(crucia(l|is)|fundamenta(l|is)|essencia(l|is)|primordia(l|is)|robust[oa]s?|abrangentes?|inovador[ae]?s?|poderos[oa]s?|holístic[oa]|imprescindíve(l|is)|vibrante|sinergia|ecossistema|jornada|cenário atual)\b/i,
    /\b(papel (central|importante|chave)|potencializ|alavanc|impulsion|desbloque|revolucion|mergulh)/i,
    /\b(vale (notar|lembrar|ressaltar|destacar|dizer|a pena)|é importante (notar|ressaltar|destacar|lembrar)|cabe (ressaltar|destacar)|em (resumo|suma|última análise)|no fim das contas|na prática,|ou seja,|em outras palavras)/i,
    /\b(nesta|esta) (página|seção) (explica|mostra|descreve|reúne|apresenta|diz)/i,
    /, (assim )?(garantindo|permitindo|tornando|promovendo|destacando|ressaltando|proporcionando|reforçando|contribuindo|evidenciando)\b/i,
    /\b(imagine|pense em|repare|digamos)\b/i,
    /\b(você|seu computador|vamos|nossa?s?)\b/i,
    /\b(especialistas|estudos (mostram|indicam)|amplamente reconhecid)/i,
  ],
  en: [
    /\b(is|are|was) ?n[o']t [^.;:]{1,60}[,:;] (it|they|but)\b/i,
    /\bnot (just|only|merely|simply)\b/i,
    /\b(more than (just|a)|rather than (just|merely))\b/i,
    /\b(crucial|pivotal|vital|essential|robust|comprehensive|seamless(ly)?|cutting-edge|groundbreaking|powerful|holistic|intricate|tapestry|testament|landscape|ecosystem|realm|journey|meticulous(ly)?|vibrant|notabl[ey])\b/i,
    /\b(delv|leverag|(?<!with )underscor|showcas|foster|empower|unlock|harness|elevat|streamlin|garner|bolster)/i,
    /\b(it('s| is) (worth|important)|worth noting|in (summary|conclusion|essence|short)|ultimately|at its core|in other words|that said|moreover|furthermore|additionally)\b/i,
    /\bthis (page|section) (explains|shows|describes|covers|presents)/i,
    /, (thus |thereby )?(ensuring|allowing|making|enabling|highlighting|reflecting|emphasizing|contributing|providing|demonstrating)\b/i,
    /\b(imagine|think of|let's|say you)\b/i,
    /\b(you|your|we|our)\b/i,
    /\b(experts|studies show|widely (regarded|recognized))\b/i,
    /\b(serves|stands|acts) as\b/i,
  ],
};
const ANY = [/[—–]/, /\*\*/, /!(\s|$)/, /…|\.\.\.\s*$/];

for (const [id, rules] of Object.entries(RULES)) {
  const dir = new URL(`content/${id}/`, import.meta.url);
  test(`writing, ${id}`, { skip: !existsSync(dir) }, () => {
    const found = [];
    const check = (where, text) => {
      for (const r of [...rules, ...ANY]) {
        const m = text.match(r);
        if (m) found.push(`${where}: "${m[0]}" in: ${text.slice(Math.max(0, m.index - 40), m.index + 80)}`);
      }
    };
    for (const f of readdirSync(new URL("pages/", dir))) {
      for (const block of readFileSync(new URL(`pages/${f}`, dir), "utf8").split(/\n\n/)) {
        if (block.startsWith("    ")) continue;
        const text = block.replace(/`[^`]*`/g, "x").replace(/\]\([^)]*\)/g, "]").replace(/\n/g, " ");
        check(f, text);
        if (!f.startsWith("perguntas") && text.includes("?")) found.push(`${f}: question in: ${text.slice(0, 80)}`);
      }
    }
    for (const f of ["tables.json", "pages.json", "ui.json"]) {
      const walk = (v) => (typeof v === "string" ? check(f, v.replace(/`[^`]*`/g, "x")) : Object.values(v).forEach(walk));
      walk(JSON.parse(readFileSync(new URL(f, dir), "utf8")));
    }
    assert.deepEqual(found, []);
  });
}

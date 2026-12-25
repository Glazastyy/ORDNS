# ordns.org

Arquivos do site estático do ORDNS (branch `site`). O build gera HTML puro em `dist/` a partir do texto em `content/`, sem JS no cliente, imagens ou fontes externas.

## Uso

```sh
bun build.mjs                   # gera dist/
bun test                        # testes de links, tabelas, traduções e redação
bun install && bun run dev      # servidor local via wrangler (localhost:8787)
```

O idioma padrão é inglês (`content/en`), servido em `/`, e o português (`content/pt`) fica em `/pt/`. O guia de redação está em [ESTILO.md](ESTILO.md).

## Estrutura

- `site.json`: URL base, idioma padrão e ordem das páginas.
- `content/<idioma>/`: `language.json` (código, nome e direção `ltr`/`rtl`), `ui.json`, `pages.json` (títulos, descrições e slugs), `tables.json` e os textos em `pages/*.txt`.
- `build.mjs` e `markup.mjs`: gerador e parser dos `.txt`.
- `worker.mjs` e `wrangler.jsonc`: Worker da Cloudflare que serve os arquivos gerados em `dist/`.

Para adicionar outro idioma, copie `content/en/` para `content/<codigo>/`, ajuste `language.json` e traduza os valores dos JSONs e os arquivos `.txt` (mantendo as chaves e os nomes de arquivo). O que faltar cai em inglês com aviso no build; chaves inválidas, âncoras ou links quebrados falham no `bun build.mjs`.

## Formato dos `.txt`

Blocos separados por linha em branco:

```
# Título
## Subtítulo

Parágrafo com **negrito**, `código`, [link](https://exemplo.org) e [link interno](page:seguranca).

- item de lista
1. item numerado

    bloco de código (4 espaços)

{table:latencia}

Termo
:: Definição
```

## Deploy

`bun run deploy` roda `bun test`, `bun build.mjs` e `wrangler deploy`. Os arquivos de `dist/` vão embutidos no Worker `ordns-site`.

`ordns.org` e `www.ordns.org` são custom hostnames na zona `glazastov.net` (rotas em `wrangler.jsonc`, com DNS apontando para `cf-proxy.glazastov.net`).

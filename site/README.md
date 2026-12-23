# Site do ORDNS

HTML puro, sem JavaScript, imagens ou fontes, e sem estilo além do padrão do navegador. A única regra de CSS faz tabelas
e códigos largos rolarem sozinhos no celular. Todo o texto fica em `content/`, em `.json` e `.txt`; o código não contém
nenhuma frase.

```sh
node build.mjs          # gera dist/; não precisa instalar nada
node --test             # links, tabelas, tamanho das páginas, traduções, redação
npm install && npm run dev      # como na Cloudflare, em http://localhost:8787
```

O site tem versões em português (`content/pt`) e em inglês (`content/en`). As regras de redação e suas fontes estão em
[ESTILO.md](ESTILO.md).

## Onde está cada texto

| Arquivo | Conteúdo |
|---|---|
| `site.json` | Endereço, idioma padrão e ordem das páginas |
| `content/<idioma>/language.json` | Código, nome do idioma e direção (`ltr` ou `rtl`) |
| `content/<idioma>/ui.json` | Rodapé, "anterior", "próxima" etc. |
| `content/<idioma>/pages.json` | Título, descrição e endereço de cada página |
| `content/<idioma>/tables.json` | Tabelas |
| `content/<idioma>/pages/*.txt` | O texto das páginas |

## Traduzir

1. Copie `content/en` para, por exemplo, `content/es` e ajuste `language.json`.
2. Traduza os valores dos `.json` (menos as chaves) e os `.txt`. Mantenha os nomes dos arquivos. Os `slug` podem ser
   traduzidos.
3. Rode `node build.mjs`.

Pode ser aos poucos: apague o que ainda não traduziu. O que faltar aparece em português, com um aviso, e é listado pelo
`build.mjs`. As páginas ganham sozinhas os links entre idiomas. Chaves desconhecidas e links quebrados são erros.

Ao traduzir um título, traduza também os links que apontam para ele: `[texto](page:protocolo#novo-titulo)`.

## Formato dos `.txt`

Blocos são separados por uma linha em branco.

```
# Título            ## Subtítulo
Parágrafo com **negrito**, `código`, [link](https://exemplo.org) e [link interno](page:seguranca).

- item de lista
  que continua na linha de baixo

1. item numerado

    código ou desenho, com quatro espaços

{table:latencia}

Termo
:: Definição
```

## Publicar

`npm run deploy` testa, gera e envia para a Cloudflare Workers. As páginas vão dentro do próprio
Worker (`worker.mjs`), que não busca nada em lugar nenhum. `ordns.org` e `www.ordns.org`
são *custom hostnames* da zona `glazastov.net`, e por isso `wrangler.jsonc` usa rotas nessa zona, e não *custom domains*.
No DNS de `ordns.org`, os dois nomes precisam apontar para `cf-proxy.glazastov.net`.

# Hierarquia, registros e portas

## Quem assina o quê

| Quem | Assina | Servidores |
|---|---|---|
| Raiz | a lista de TLDs: chave e servidores de cada um | validadores finalizam a lista; réplicas a copiam |
| TLD | a autorização de cada domínio: chave e servidores do dono | os do TLD |
| Dono do domínio | os próprios registros e as delegações de subdomínios | os do dono, ou de quem ele contratar |
| Resolvedor público (como 1.1.1.1) | nada | copia e entrega o que os outros assinaram, com a prova |

- **Só a raiz usa consenso.** Publicar um registro é assinar a versão nova da zona e mandá-la aos servidores dela: uma
  ida e volta. Autorizar um TLD leva por volta de 1,3 s ([medições](avaliacao.md#hierarquia)).
- **Mudanças são percebidas em uns 2 s**, e não ao fim do TTL. Quem tem respostas em cache pergunta às zonas em uso, em
  lote, se há versão nova.
- **`ordns node-init resolver`** cria um resolvedor público. `ordns resolve --resolver` pergunta a ele e confere a cadeia
  de assinaturas desde a raiz, então ele não consegue inventar uma resposta.
- **Troca de chave:** `ordns zone rotate`, novo pedido ao pai, e `ordns zone retire` depois que vencer o TTL da delegação
  antiga.
- **Nomes escondidos dos próprios servidores:** `ordns zone init --evaluator ...` divide entre avaliadores a chave que
  leva de um nome ao índice dele. Sem isso, os índices podem ser calculados por quem conhece o domínio.

## Quando a raiz ou o TLD caem

Quem já resolveu um domínio guarda em disco as chaves e os servidores da raiz até ele. Se a raiz, o TLD ou os dois
param, as consultas seguem indo direto aos servidores do domínio, inclusive para nomes nunca consultados e para
registros alterados depois da queda. Isso vale também após reiniciar, e o dono continua publicando. As delegações não
perdem o efeito por falta de renovação; só uma versão mais nova, assinada por quem tem a chave, as substitui.

Para um domínio que o cliente **nunca** viu, ele precisa de alguém que tenha a delegação: o TLD ou um resolvedor público.
Se o servidor do próprio domínio cair, valem as cópias em outros servidores e resolvedores, até vencer a assinatura da
zona (14 dias, renovada por `ordns zone renew --every`).

## Tipos de registro

São 88 tipos, os da tabela da IANA com formato publicado, com leitura e escrita no formato dos arquivos mestres: A, AAAA,
NS, CNAME, DNAME, SOA, PTR, MX, TXT, SRV, NAPTR, CAA, TLSA, SMIMEA, SSHFP, SVCB, HTTPS, URI, LOC, CERT, DS, DNSKEY,
RRSIG, NSEC, NSEC3, OPENPGPKEY, os históricos (WKS, HINFO, X25, A6…) e os demais. Os que ainda não existem usam a
notação da RFC 3597, `TYPE65280 \# 4 0a000001`. Curingas funcionam, e CNAME e DNAME são seguidos entre zonas.

**ALIAS** completa a lista. Ele copia só os endereços (A e AAAA) de outro nome, e por isso pode ficar na raiz do domínio,
ao lado de SOA, MX e TXT, onde o CNAME é proibido:

```sh
ordns zone set glazastov.json glazastov.net "ALIAS 300 www.glazastov.net." "MX 3600 10 mail.glazastov.net."
```

- Quem resolve segue o alvo e responde A e AAAA em nome do domínio, com o menor TTL do caminho. O software existente só
  vê endereços comuns.
- Não pode haver A nem AAAA no mesmo nome, porque é o lugar deles que o ALIAS ocupa. CNAME continua valendo como sempre.
- Se o alvo estiver fora do ORDNS, a ponte e o `stub` precisam de `--legacy` para buscar os endereços. Essa parte vem do
  DNS convencional, sem as garantias daqui.
- O número do tipo é 65401, de uso privado, o mesmo do PowerDNS: uma zona dele é transferida sem conversão.

## Portas

| Porta | Uso | Opção |
|---|---|---|
| **4853/UDP** | Entre nós, e dos clientes a eles: QUIC. Raiz, TLDs, zonas, resolvedores, todos os papéis | `node-init --listen` |
| 5853/UDP e TCP | DNS comum da ponte e do `stub`, na própria máquina | `--dns` |
| 853/TCP | DNS sobre TLS (DoT) | `--dot` |
| 443/TCP | DNS sobre HTTPS (DoH), em `/dns-query`, misturado ao tráfego da web | `--doh` |
| 853/UDP | DNS sobre QUIC (DoQ) | `--doq` |
| 7853/TCP | DoH sem TLS, para ficar atrás de um proxy | `--doh-proxy` |
| 6853/UDP | Aviso NOTIFY recebido por `zone sync` | `--notify` |

São só os padrões: todo endereço aceita `IP:PORTA`, e a delegação leva a porta escolhida. Em dezembro de 2026, 4853, 5853,
6853 e 7853 não tinham dono no registro da IANA; o ORDNS ainda não as registrou lá. Dois nós na mesma máquina precisam
de portas ou de endereços diferentes.

## DoT, DoH e DoQ

Um mesmo processo atende por todos os caminhos que o operador ligar, com um só cache. Na ponte, `ordns bridge --dns --dot
--doh --cert cadeia.pem --key chave.pem`. Em um servidor de zonas ou resolvedor, que assim atende o protocolo próprio e o
DNS comum juntos:

```sh
ordns node-init resolver r.node --advertise 203.0.113.1
ordns server dns r.node --dot --doh --doq --cert cadeia.pem --key chave.pem --legacy 9.9.9.9
ordns node r.node
```

Só abre o que foi pedido. O certificado renovado é relido sem reiniciar. Quem usa DoT ou DoH recebe a resposta que o
servidor conferiu, e confia nele; a conferência de ponta a ponta continua sendo do cliente ORDNS.

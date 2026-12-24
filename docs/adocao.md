# Adotar o ORDNS sem trocar o DNS que você já tem

Nada precisa ser substituído. São duas peças, e cada uma serve sozinha:

```
 quem publica                                      quem resolve
┌──────────────────────┐  AXFR/NOTIFY  ┌───────┐  ┌──────────────┐   DNS   ┌─────────────────────┐
│ BIND, NSD, Knot,     │──────────────▶│ ORDNS │─▶│ ordns bridge │◀────────│ Unbound, BIND,      │◀── usuários
│ PowerDNS… (como hoje)│ ordns zone    │       │  │ (resolvedor  │         │ PowerDNS, CoreDNS…  │
└──────────────────────┘      sync     └───────┘  │  verificado) │         │ (como hoje)         │
                                                  └──────────────┘         └─────────────────────┘
```

Só os TLDs autorizados pela raiz do ORDNS e os escopos opacos passam por ele. Todo o resto continua onde estava.

## Resolvedores

**1. Rode a ponte** ao lado do resolvedor. Ela consulta os servidores de cada zona, confere as assinaturas, usa apenas conexões de saída e fala
DNS comum:

```sh
ordns bridge --directory directory.json        # em 127.0.0.1:5853; outra porta: --dns 127.0.0.1:PORTA
```

**2. Gere a configuração** para o servidor que você usa e inclua-a na que já existe:

```sh
ordns connect unbound      # ou bind, powerdns, knot, dnsmasq, coredns, resolved
```

| Servidor | Versão ensaiada | Observação |
|---|---|---|
| Unbound | 1.19.2 e 1.24.2, com validação DNSSEC | não guarda cópia: a ponte já é o cache |
| BIND | 9.18.39 e 9.20.24, com validação DNSSEC | `validate-except` vai dentro de `options` |
| PowerDNS Recursor | 5.3.5 e 4.9.3, com validação DNSSEC | `powerdns` gera YAML; até a 5.0, use `powerdns4` |
| Knot Resolver | 5.7.2 | não guarda cópia |
| dnsmasq | 2.91 | |
| CoreDNS | 1.15.0 | só com `forward`, ou com o plugin abaixo |
| systemd-resolved | **não ensaiado** | |

`scripts/existing-dns.sh` repete o ensaio com os servidores verdadeiros: resolve, altera a zona no BIND, confere que
a mudança e a remoção chegam a todos, desliga a raiz e o TLD e confere que nomes novos e alterados continuam
resolvendo, derruba a ponte e confere que ninguém recua para o DNS convencional.

### Plugin do CoreDNS

Em `plugins/coredns`. Descobre sozinho, na ponte, quais namespaces são do ORDNS, e acompanha as mudanças:

```
.:53 {
    ordns 127.0.0.1:5853
    forward . 1.1.1.1
    cache
}
```

`go build ./cmd/coredns` gera um CoreDNS com ele e com todos os plugins usuais. Para incluí-lo num build próprio,
ponha `ordns:github.com/glazastyy/ordns/plugins/coredns` antes de `cache` no `plugin.cfg`. Enquanto a lista de escopos
não for conhecida, ele responde `SERVFAIL` a tudo, para não mandar um nome migrado ao lugar errado.

### Por que desligar o DNSSEC nesses escopos

A ponte verifica cada resposta desde a raiz do ORDNS, mas não tem as chaves DNSSEC da zona pai. Um
resolvedor validante exigiria assinaturas que não existem. A exceção vale só para os escopos migrados. Entre a ponte
e o resolvedor não há autenticação: mantenha os dois na mesma máquina ou numa rede confiável (`--public` é exigido
para escutar fora do loopback).

### Cache

- **A ponte guarda respostas prontas para envio** e pergunta a cada 2 s, em lote, se as zonas em uso têm versão nova. O
  que mudou é descartado na hora, sem esperar o TTL. No modo opaco, em que ela tem a cópia inteira, o descarte é imediato.
- **Raiz e TLD fora do ar não derrubam a ponte:** ela guarda em disco as chaves e os servidores já conferidos, também
  para depois de reiniciar. Registros cuja assinatura venceu não são servidos: a resposta é `SERVFAIL`.
- **O resolvedor à frente ainda segue o TTL.** Unbound e Knot são configurados para não guardar cópia. BIND, PowerDNS e
  dnsmasq guardam, assim como o CoreDNS com `cache` diante de `forward`, e uma revogação só chega aos usuários quando a cópia vence. `--max-ttl 30` limita isso.
- **Memória limitada:** `--answers` e `--names` fixam o tamanho; o menos usado sai primeiro.
- `dig @127.0.0.1 -p 5853 CH TXT stats.ordns.` mostra acertos, buscas e falhas; `scopes.ordns.` mostra os escopos.

### Consultas cifradas: DoT, DoH e DoQ

A mesma ponte pode atender aparelhos e navegadores diretamente, sem resolvedor à frente:

```sh
ordns bridge --dns --dot --doh --cert /etc/letsencrypt/live/dns.exemplo/fullchain.pem \
  --key /etc/letsencrypt/live/dns.exemplo/privkey.pem --legacy 9.9.9.9
```

- Cada opção liga um caminho, na porta padrão (853 para DoT, 443 para DoH, 853/UDP para DoQ) ou na que você indicar, como em
  `--dot 0.0.0.0:8853`. Se nenhuma for dada, só o DNS comum fica ligado, em 127.0.0.1:5853.
- O endereço do DoH é `https://dns.exemplo/dns-query`, com HTTP/1.1 e HTTP/2. Quem observa a rede vê tráfego HTTPS para
  aquele servidor, sem as perguntas nem as respostas, cujo tamanho é arredondado (RFC 8467).
- **Atrás de nginx, Caddy ou outro proxy**, use `--doh-proxy`: ele atende HTTP sem TLS em 127.0.0.1:7853, e o proxy
  fica com o certificado e a porta 443. No nginx: `location /dns-query { proxy_pass http://127.0.0.1:7853; }`.
- O certificado é relido quando o arquivo muda. DoT, DoH e DoQ podem escutar em qualquer endereço; DNS comum e
  `--doh-proxy` fora da própria máquina exigem `--public`.
- Sem `--legacy`, nomes que não são do ORDNS recebem `REFUSED`. Com ele, um serviço aberto resolve qualquer nome para
  qualquer pessoa: limite o acesso no firewall ou no proxy, porque a ponte não limita o ritmo por origem.

### Delegação pública

Quem administra a zona pai pode delegar o escopo a pontes públicas com registros NS comuns, e então qualquer
resolvedor do mundo chega ao ORDNS sem configurar nada: `ordns bridge --public --ns ns1.exemplo --ns ns2.exemplo`. O
usuário final perde a verificação de ponta a ponta e passa a confiar na ponte, como hoje confia num servidor DNS. A
delegação não pode ser assinada com DNSSEC.

## Donos de zonas

O servidor autoritativo atual continua sendo o lugar onde a zona é editada. Para ele, o ORDNS é mais um secundário:

```sh
ordns zone init empresa.json empresa.example --server meu.node.public    # uma vez; o dono de `example` delega (ver README)
ordns zone sync empresa.json --from 192.0.2.53:53 --tsig chave.txt --dry-run
ordns zone sync empresa.json --from 192.0.2.53:53 --tsig chave.txt --every 300 --notify 0.0.0.0
```

No servidor, basta permitir a transferência e o aviso. No BIND:

```
key xfer { algorithm hmac-sha256; secret "..."; };      // chave.txt: hmac-sha256:xfer:...
zone "empresa.example" { ...; allow-transfer { key xfer; }; also-notify { 198.51.100.7 port 6853; }; };
```

- Só a diferença é publicada, e a assinatura da zona é renovada sozinha antes de vencer.
- **Todos os tipos de registro passam**, com curingas. O ALIAS do PowerDNS também, desde que o servidor não o expanda na
  transferência; em servidores que não o conhecem, escreva-o como `TYPE65401`. Fica de fora, e é listado, o que não pertence à zona: nomes
  abaixo de uma delegação a terceiros, por exemplo.
- Uma delegação NS comum é publicada como está, e a ponte a entrega ao resolvedor. Para que o subdomínio também seja
  verificado, delegue-o com `ordns zone delegate`.
- Se mais da metade dos nomes sumir de uma vez, a sincronização para, até que você passe `--allow-shrink`.
- Sem `--tsig`, quem controla o caminho até o servidor controla a zona.

## Desempenho

Os números estão em [avaliacao.md](avaliacao.md#a-ponte-sob-carga). Em resumo: respostas já conhecidas saem no mesmo
ritmo de um Unbound ou NSD na mesma máquina, porque nada atravessa a rede. Um nome **nunca visto** por aquela ponte
custa uma ida ao servidor da zona, e de duas a três se o domínio também for novo. Zonas que escondem os nomes dos
próprios servidores e escopos opacos somam uma ida aos avaliadores; sob carga, até 64 nomes viajam juntos com uma única
prova.

Para um serviço do porte de 1.1.1.1 ou 8.8.8.8:

- **O caminho quente escala com núcleos e máquinas**, como em qualquer resolvedor: pontes não conversam entre si.
- **O limite são os nomes novos.** Uma enxurrada de subdomínios aleatórios vira consultas aos servidores da zona, como
  no DNS. Estes limitam o ritmo por origem (`rate_per_second`), e um operador desse porte precisaria de limite negociado.
- **Não é preciso guardar todas as zonas.** `ordns node-init resolver` cria um resolvedor que busca o que lhe pedem e
  repassa com as provas; `ordns server follow` mantém cópias inteiras das zonas escolhidas. Só os escopos opacos exigem
  a base completa.
- Nada disto foi testado em rede pública, com tráfego real, nem auditado.

## Privacidade: o que muda e o que não muda

Num escopo opaco, a ponte tem a cópia inteira e nenhuma leitura sai da máquina. Na hierarquia, os servidores de uma zona
veem que alguém leu um objeto cifrado; se a zona não usa avaliadores, conseguem saber qual, testando nomes. Quem opera o resolvedor e a ponte **vê** as consultas, como em qualquer DNS. Para
que nem a réplica saiba, o usuário usa o cliente ORDNS diretamente, com `--private` (criptografia homomórfica) e
`--oblivious`.

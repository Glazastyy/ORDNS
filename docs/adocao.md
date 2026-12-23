# Adotar o ORDNS sem trocar o DNS que você já tem

Nada precisa ser substituído. São duas peças, e cada uma serve sozinha:

```
 quem publica                                      quem resolve
┌──────────────────────┐  AXFR/NOTIFY  ┌───────┐  ┌──────────────┐   DNS   ┌─────────────────────┐
│ BIND, NSD, Knot,     │──────────────▶│ ORDNS │─▶│ ordns bridge │◀────────│ Unbound, BIND,      │◀── usuários
│ PowerDNS… (como hoje)│ ordns zone    │       │  │ (réplica     │         │ PowerDNS, CoreDNS…  │
└──────────────────────┘      sync     └───────┘  │  verificada) │         │ (como hoje)         │
                                                  └──────────────┘         └─────────────────────┘
```

Só os escopos que a governança da rede migrou passam pelo ORDNS. Todo o resto continua onde estava.

## Resolvedores

**1. Rode a ponte** ao lado do resolvedor. Ela mantém uma réplica verificada, usa apenas conexões de saída e fala
DNS comum:

```sh
ordns bridge --listen 127.0.0.1:5300 --directory directory.json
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
a mudança e a remoção chegam a todos, derruba a ponte e confere que ninguém recua para o DNS convencional.

### Plugin do CoreDNS

Em `plugins/coredns`. Descobre sozinho, na ponte, quais escopos migraram, e acompanha as mudanças:

```
.:53 {
    ordns 127.0.0.1:5300
    forward . 1.1.1.1
    cache
}
```

`go build ./cmd/coredns` gera um CoreDNS com ele e com todos os plugins usuais. Para incluí-lo num build próprio,
ponha `ordns:github.com/glazastyy/ordns/plugins/coredns` antes de `cache` no `plugin.cfg`. Enquanto a lista de escopos
não for conhecida, ele responde `SERVFAIL` a tudo, para não mandar um nome migrado ao lugar errado.

### Por que desligar o DNSSEC nesses escopos

A ponte verifica cada resposta contra o estado finalizado da rede, mas não tem as chaves DNSSEC da zona pai. Um
resolvedor validante exigiria assinaturas que não existem. A exceção vale só para os escopos migrados. Entre a ponte
e o resolvedor não há autenticação: mantenha os dois na mesma máquina ou numa rede confiável (`--public` é exigido
para escutar fora do loopback).

### Cache

- **A ponte guarda respostas prontas para envio** e as descarta quando deixam de ser verdade, não quando um TTL vence:
  alteração, remoção, criação do nome, revogação, troca de configuração. Se o estado envelhece além do limite da rede,
  ela responde `SERVFAIL` em vez de servir dado velho.
- **O resolvedor à frente ainda segue o TTL.** Unbound e Knot são configurados para não guardar cópia. BIND, PowerDNS e
  dnsmasq guardam, assim como o CoreDNS com `cache` diante de `forward`, e uma revogação só chega aos usuários quando a cópia vence. `--max-ttl 30` limita isso.
- **Memória limitada:** `--answers` e `--names` fixam o tamanho; o menos usado sai primeiro.
- `dig @127.0.0.1 -p 5300 CH TXT stats.ordns.` mostra acertos, buscas e falhas; `scopes.ordns.` mostra os escopos.

### Delegação pública

Quem administra a zona pai pode delegar o escopo a pontes públicas com registros NS comuns, e então qualquer
resolvedor do mundo chega ao ORDNS sem configurar nada: `ordns bridge --public --ns ns1.exemplo --ns ns2.exemplo`. O
usuário final perde a verificação de ponta a ponta e passa a confiar na ponte, como hoje confia num servidor DNS. A
delegação não pode ser assinada com DNSSEC.

## Donos de zonas

O servidor autoritativo atual continua sendo o lugar onde a zona é editada. Para ele, o ORDNS é mais um secundário:

```sh
ordns zone init empresa.json empresa.example           # uma vez; a AR emite a credencial (ver README)
ordns zone sync empresa.json --from 192.0.2.53:53 --tsig chave.txt --dry-run
ordns zone sync empresa.json --from 192.0.2.53:53 --tsig chave.txt --every 300 --notify 0.0.0.0:5353
```

No servidor, basta permitir a transferência e o aviso. No BIND:

```
key xfer { algorithm hmac-sha256; secret "..."; };      // chave.txt: hmac-sha256:xfer:...
zone "empresa.example" { ...; allow-transfer { key xfer; }; also-notify { 198.51.100.7 port 5353; }; };
```

- Só a diferença é publicada; concessões perto do fim são renovadas sozinhas.
- **O que não cabe no perfil v0.1** (curingas, SRV, CAA, delegações…) é listado e **impede** a publicação, porque os
  resolvedores passariam a ouvir que esses nomes não existem. `--partial` aceita a perda.
- Se mais da metade dos nomes sumir de uma vez, a sincronização para, até que você passe `--allow-shrink`.
- Sem `--tsig`, quem controla o caminho até o servidor controla a zona.

## Desempenho

Os números estão em [avaliacao.md](avaliacao.md#a-ponte-sob-carga). Em resumo: respostas já conhecidas saem no mesmo
ritmo de um Unbound ou NSD na mesma máquina, porque nada atravessa a rede. Um nome **nunca visto** por aquela ponte
custa uma ida a `t` avaliadores; sob carga, até 64 nomes viajam juntos com uma única prova. O material de cada nome é
lembrado enquanto couber em `--names` e a chave dos avaliadores não mudar, então o custo ocorre uma vez por nome, não
uma vez por TTL.

Para um serviço do porte de 1.1.1.1 ou 8.8.8.8:

- **O caminho quente escala com núcleos e máquinas**, como em qualquer resolvedor: pontes não conversam entre si.
- **O limite são os nomes novos.** Uma enxurrada de subdomínios aleatórios força avaliações. Os avaliadores limitam o
  ritmo por origem (`rate_per_second`), e um operador desse porte precisaria de um limite negociado.
- **Cada ponte guarda o estado inteiro.** Isso foi exercitado com milhares de objetos, não com centenas de milhões.
- Nada disto foi testado em rede pública, com tráfego real, nem auditado.

## Privacidade: o que muda e o que não muda

Com réplica local, nenhuma leitura sai da máquina: os operadores do ORDNS não veem o que é consultado, e os
avaliadores só veem pontos cegos. Quem opera o resolvedor e a ponte **vê** as consultas, como em qualquer DNS. Para
que nem a réplica saiba, o usuário usa o cliente ORDNS diretamente, com `--private` (criptografia homomórfica) e
`--oblivious`.

# Avaliação experimental

Medições pedidas pelas seções 12.2 e 15 da especificação, e as da hierarquia. Servem para comparar escolhas e achar defeitos; **não**
demonstram maturidade nem superioridade sobre o DNS.

## Como reproduzir

```sh
cargo run --release -p ordns-eval -- all --samples 200      # tudo, menos provas reais
cargo run --release -p ordns-eval -- hierarchy              # raiz, TLD, domínio
cargo run --release -p ordns-eval -- private-reads          # leituras privadas por tamanho da base
scripts/existing-dns.sh target/release/ordns <diretório vazio>   # com os servidores DNS de hoje
cargo run --release -p ordns-zkp --features prove --example prove_bench
scripts/real-proof-e2e.sh <ordns com --features prove> <diretório vazio>
```

**Máquina:** virtual, 4 núcleos Intel Xeon a 2,3 GHz, 15 GB de memória, Linux 6.18, sem GPU. Clientes, 15 nós e a
linha de base DNS dividem essa máquina, sem outra carga durante a medição, exceto onde se diz o contrário.

**Código medido:** commit `f96b7b5`, exceto a seção "Hierarquia", que é posterior. Depois dele, o nó passou a usar outra versão da biblioteca que codifica mensagens
DNS (hickory 0.26). As tabelas não foram refeitas; o caminho das respostas em cache não usa essa biblioteca.

**Rede emulada:** todo enlace passa por um proxy que atrasa, descarta e conta octetos. RTT em ms a partir do
cliente, e também entre nós, conforme o destino:

| Destino | RTT |
|---|---|
| 7 avaliadores (`t` = 4) | 15, 35, 60, 90, 130, 170, 220 |
| 4 validadores (quórum 3) | 30, 90, 150, 210 |
| 2 réplicas | 20, 120 |
| relay, gateway | 20, 40 |
| resolvedor DNS | 20 |

**Dados sintéticos:** 8 zonas com 32 nomes, um registro A cada. O DNS serve os mesmos nomes em duas zonas
encadeadas (ECDSA P-256, NSEC3 sem iterações), com cliente validante hickory 0.25.

**Critério de falha:** erro, resposta não validada ou prazo esgotado. Percentis pelo posto mais próximo; intervalos
de confiança de 95 % por bootstrap com 1000 reamostras.

**O que favorece cada lado.** O DNS tem um único servidor, próximo, que já detém todas as zonas: não há recursão. O
hickory 0.25 refaz a cadeia de validação a cada nome; um validador que guarde as chaves da zona gastaria cerca de
um RTT (20 ms) em "nome novo". Do lado do ORDNS, as provas são de laboratório (64 octetos em vez de 223 KB), o que
**subestima os octetos** das publicações. Leituras não trazem a prova, só o seu resumo. Octetos são a carga de transporte, sem
cabeçalhos IP, UDP ou TCP.

## Hierarquia

Mesma rede emulada. Cada zona tem dois servidores, a 20 e a 120 ms. Um domínio por dono, 40 donos, registros com TTL de
300 s.

| Operação | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|
| raiz autoriza um TLD, até a finalidade | 12 | 1352.2 | 2374.3 | 2374.3 |
| TLD autoriza um domínio, em todos os servidores dele | 40 | 123.9 | 124.6 | 125.0 |
| dono publica a zona pela primeira vez, em todos | 40 | 146.4 | 359.2 | 826.2 |
| dono publica um registro, em todos | 40 | 124.1 | 125.0 | 125.1 |
| resolvedor em uso percebe a mudança (TTL 300 s) | 20 | 1390.3 | 1927.2 | 2053.1 |
| consulta, cliente recém-iniciado e sem memória | 40 | 434.8 | 523.6 | 612.6 |
| consulta, domínio nunca visto | 39 | 45.7 | 47.0 | 48.2 |
| consulta, outro nome de um domínio visto | 39 | 22.9 | 24.9 | 25.0 |
| consulta repetida | 39 | 0.0 | 0.0 | 0.0 |
| sem raiz nem TLD: primeira consulta após reiniciar | 1 | 48.1 | 48.1 | 48.1 |
| sem raiz nem TLD: nome nunca visto de domínio visto | 38 | 23.3 | 24.0 | 24.1 |

- **Publicar custa uma ida e volta ao servidor mais distante** (120 ms). No modo opaco, com prova de laboratório, são
  1,4 s até a finalidade; com prova real, mais de uma hora.
- **Primeira consulta a um domínio:** uma ida ao TLD e uma ao domínio, 46 ms. Outro nome dele: uma ida, 23 ms.
- **O início sem memória custa 435 ms** porque inclui abrir conexões e conferir o checkpoint da raiz com vários nós.
- A mudança é percebida por perguntas a cada 2 s, daí a média próxima de 1 s e o máximo próximo de 2 s.
- "Sem raiz nem TLD" foi medido depois de desligar todos eles, com um cliente que só tinha o que gravou em disco.
- As linhas com n = 12 e n = 1 têm poucos dados: os percentis altos delas não dizem muito.

Sem rede, o custo de uma zona grande, com 20 mudanças de um nome cada:

| Nomes na zona | criar e assinar tudo, s | mudar um nome, ms | servidor confere e grava a mudança, ms | envio da mudança, octetos |
|---|---|---|---|---|
| 1000 | 0.01 | 0.2 | 0.2 | 585 |
| 10000 | 0.13 | 0.2 | 0.2 | 585 |
| 100000 | 1.14 | 0.3 | 0.2 | 587 |

O custo de uma mudança quase não depende do tamanho da zona. Zonas maiores que 100 mil nomes não foram medidas.

## Latência

Esta seção e as seguintes, até a ponte, medem o **modo opaco**.

| Cenário | n | p50 ms [IC 95 %] | p95 ms | p99 ms | octetos/consulta | falhas |
|---|---|---|---|---|---|---|
| DNSSEC/UDP, a frio | 200 | 177.7 [176.7; 178.7] | 196.6 | 202.7 | 3184 | 0.0 % |
| DoH + DNSSEC, a frio | 200 | 250.0 [247.4; 253.9] | 271.5 | 283.2 | 5569 | 0.0 % |
| ORDNS, a frio | 200 | 454.9 [440.9; 465.2] | 715.3 | 864.2 | 51221 | 0.0 % |
| ORDNS oblíquo, a frio | 200 | 1181.9 [1152.5; 1231.7] | 1586.6 | 2420.5 | 182465 | 0.0 % |
| ORDNS privado, dois servidores, a frio | 100 | 619.0 [565.1; 669.1] | 863.2 | 1011.2 | 72997 | 0.0 % |
| ORDNS privado, homomórfico, a frio | 100 | 804.3 [764.4; 1566.7] | 1865.4 | 1935.8 | 703861 | 0.0 % |
| DNSSEC/UDP, nome novo | 200 | 175.4 [174.1; 176.8] | 187.3 | 187.9 | 3184 | 0.0 % |
| DoH + DNSSEC, nome novo | 200 | 171.8 [171.4; 172.2] | 186.3 | 222.5 | 3940 | 0.0 % |
| ORDNS, nome novo | 200 | 216.0 [214.2; 216.7] | 339.2 | 429.0 | 13597 | 0.0 % |
| ORDNS oblíquo, nome novo | 200 | 459.4 [441.2; 490.3] | 828.7 | 929.0 | 76435 | 0.0 % |
| ORDNS privado, dois servidores, nome novo | 100 | 447.2 [402.3; 458.9] | 640.6 | 679.6 | 36042 | 0.0 % |
| ORDNS privado, homomórfico, nome novo | 100 | 671.3 [631.3; 680.7] | 949.0 | 1543.3 | 666205 | 0.0 % |
| ORDNS, índice em cache | 200 | 226.9 [215.5; 243.9] | 548.8 | 907.6 | 7132 | 0.0 % |
| DNSSEC/UDP, resposta em cache | 200 | 0.0 [0.0; 0.0] | 0.0 | 0.0 | 0 | 0.0 % |
| DoH + DNSSEC, resposta em cache | 200 | 0.0 [0.0; 0.0] | 0.0 | 0.0 | 0 | 0.0 % |
| ORDNS, resposta em cache | 200 | 0.1 [0.1; 0.1] | 0.2 | 0.2 | 0 | 0.0 % |

- **A frio** inclui abrir conexões com avaliadores e leitores, obter o checkpoint de vários deles e avaliar a tVOPRF.
- **"Índice em cache"** força um checkpoint novo de vários leitores, e por isso não é mais rápido que "nome novo".
- **O custo do ORDNS é geográfico:** a quarta parcela da tVOPRF vem de um avaliador a 90 ms, e o checkpoint é
  conferido com mais de um leitor. Distribuir os comitês protege contra conluio e custa latência.
- **Com o modo oblíquo**, cada etapa soma relay e gateway. A frio, há ainda a emissão dos tokens cegos.

## Perdas e indisponibilidade (consultas a frio)

| Cenário | n | p50 ms [IC 95 %] | p95 ms | p99 ms | octetos/consulta | falhas |
|---|---|---|---|---|---|---|
| DNSSEC/UDP, 1 % de perda por sentido | 200 | 168.2 [167.3; 169.8] | 5170.7 | 10174.4 | 3211 | 0.0 % |
| ORDNS, 1 % de perda por sentido | 200 | 496.2 [464.1; 528.6] | 901.6 | 1142.0 | 51181 | 0.0 % |
| DNSSEC/UDP, 5 % de perda por sentido | 200 | 5162.6 [165.6; 5164.6] | 15166.7 | 20098.5 | 3369 | 0.0 % |
| ORDNS, 5 % de perda por sentido | 200 | 703.1 [645.4; 776.3] | 1443.7 | 1909.2 | 51972 | 0.0 % |
| ORDNS sem os 3 avaliadores mais próximos | 200 | 576.4 [547.7; 577.6] | 707.4 | 879.3 | 44374 | 0.0 % |
| ORDNS, também sem 1 validador e 1 réplica | 200 | 899.0 [838.3; 957.5] | 1558.4 | 1670.0 | 43138 | 0.0 % |
| ORDNS com 3 de 7 avaliadores (< t) | 16 | — | — | — | 47400 | 100.0 % |

- O hickory espera 5 s antes de repetir um datagrama perdido; daí os degraus de 5 s. É uma escolha dessa
  biblioteca, não do DNS.
- Abaixo do limiar o cliente falha, como deve: não há resposta parcial nem recuo para o DNS.

## Finalidade e propagação, checkpoint a cada 1 s

| Medida | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|
| publicação, do envio ao recibo de finalidade | 176 | 1411 | 2185 | 2500 |
| intervalo entre alturas consecutivas | 47 | 1152 | 1211 | 1223 |
| altura finalizada: do 1º nó a cada validador | 192 | 30 | 90 | 92 |
| altura finalizada: do 1º nó a cada réplica | 96 | 46 | 94 | 123 |

Publicações sem sucesso: 0.

## Finalidade e propagação, checkpoint a cada 5 s

| Medida | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|
| publicação, do envio ao recibo de finalidade | 63 | 4155 | 5515 | 6385 |
| intervalo entre alturas consecutivas | 8 | 5151 | 5265 | 5265 |
| altura finalizada: do 1º nó a cada validador | 36 | 30 | 92 | 121 |
| altura finalizada: do 1º nó a cada réplica | 18 | 64 | 80 | 80 |

Publicações sem sucesso: 0.

A publicação espera a próxima altura e atravessa três rodadas de votos. Com provas reais, soma-se o tempo de
gerá-las, que domina tudo (veja abaixo).

## Dicionário contra uma cópia integral da base

O dicionário contém todos os 128 nomes publicados (pior caso).

| Ataque | nomes confirmados | ritmo |
|---|---|---|
| ORDNS offline, só dados públicos | 0 de 128 | 58936 nomes/s (inúteis) |
| ORDNS online, com os avaliadores (controle) | 64 de 64 | 2.4 ms por nome, sujeito a quota |
| NSEC3 offline (SHA-1, 0 iterações) | 128 de 128 | 1555046 nomes/s por núcleo |

## O que o relay distingue pelo volume

| Consulta oblíqua | n | octetos no relay, média | mín. | máx. |
|---|---|---|---|---|
| nome existente | 60 | 79037 | 73088 | 79622 |
| nome inexistente | 60 | 78990 | 73035 | 79613 |

AUC de "existe" contra "não existe": 0.52 [0.42; 0.63] (0,50 = nenhuma informação).

## Correlação temporal entre objetos da mesma zona

24 zonas, 4 nomes cada, início uniforme numa janela de 20 s. O observador vê o log público e pontua cada par de objetos pela proximidade das alturas.

| Publicação | AUC [IC 95 %] | vantagem (máx. TPR−FPR) [IC 95 %] |
|---|---|---|
| imediata | 1.00 [1.00; 1.00] | 1.00 [1.00; 1.00] |
| com atraso aleatório de até 40 s | 0.48 [0.45; 0.52] | 0.02 [0.02; 0.08] |

- **Dicionário.** Nada computável com dados públicos chega aos índices. O controle online mostra o preço da
  definição do sistema: quem pode resolver um nome pode testá-lo, só que um por vez e sujeito a quota.
- **Correlação temporal.** Publicar tudo de uma vez entrega quais objetos são da mesma zona. O atraso aleatório
  reduz a vantagem, sem eliminá-la, e só quando o atraso é comparável ao intervalo entre publicações alheias.
- **Volume no relay.** Toda leitura oblíqua é completada até um tamanho comum. Antes disso a mesma medição dava AUC
  0,63 [0,52; 0,75], porque respostas negativas eram menores. O preço é banda.

## Leitura privada conforme a base cresce

Sem rede; objetos da menor classe de tamanho, mediana de 15 leituras. O servidor homomórfico usa até 4 núcleos por
leitura. "Preparo" é codificar a base inteira uma vez; depois, só os baldes alterados.

| Objetos | baldes × octetos | modo | servidor ms | cliente ms | envio KB | resposta KB | memória MB | preparo s |
|---|---|---|---|---|---|---|---|---|
| 1000 | 128 × 18432 | dois servidores | 0.0 em cada | 1.0 | 0.0 | 37 | 0 | 0 |
| 1000 | 128 × 18432 | homomórfico | 75 | 27 | 706 | 74 | 17 | 0.0 |
| 10000 | 512 × 39936 | dois servidores | 0.3 em cada | 2.3 | 0.1 | 80 | 0 | 0 |
| 10000 | 512 × 39936 | homomórfico | 274 | 30 | 930 | 148 | 134 | 0.4 |
| 100000 | 2048 × 89088 | dois servidores | 8.1 em cada | 3.3 | 0.5 | 178 | 0 | 0 |
| 100000 | 2048 × 89088 | homomórfico | 1210 | 44 | 1153 | 332 | 1208 | 2.7 |

- **O modo homomórfico custa de duas a três ordens de grandeza mais processamento** que o de dois servidores, e uma
  leitura de 1 MB de envio. Em troca, dispensa a suposição de que duas réplicas não conspiram.
- Com 100 mil objetos, a base codificada (1,2 GB) já passa do limite padrão de 1 GiB por réplica.
- O tempo cresce com a base e não se reparte entre leitores: a 100 mil objetos, uma máquina destas atenderia menos de
  uma leitura por segundo.

## A ponte sob carga

`ordns bridge` contra NSD (autoritativo) e Unbound (com a resposta em cache), na mesma máquina. Cada servidor preso a
**um** núcleo, com `dnsperf -c 8 -T 3 -q 400` nos outros três e as mesmas 20 perguntas, três rodadas de 4 s alternadas.
Os três ocuparam 100 % do núcleo, então é o servidor que está sendo medido, não o gerador.

| Servidor | consultas/s por núcleo (3 rodadas) | CPU por consulta |
|---|---|---|
| Ponte ORDNS, em cache | 264 a 315 mil | 3,2 a 3,8 µs |
| NSD | 274 a 355 mil | 2,8 a 3,6 µs |
| Unbound, em cache | 168 a 202 mil | 4,9 a 5,9 µs |

Nomes **nunca vistos** pela ponte (todos inexistentes, o pior caso: nenhum cache ajuda), com os 15 nós da rede
dividindo os mesmos 4 núcleos e sem atraso de rede emulado:

| Consultas simultâneas | nomes novos/s | latência média |
|---|---|---|
| 1 | 559 | 1,7 ms (mediana) |
| 50 | 3545 | 13,6 ms |
| 400 | 6575 | 59 ms |
| 1000 | 5900 a 6600 | 138 ms |

- Antes da avaliação em lote, a mesma máquina fazia 531 nomes novos por segundo.
- O limite de 1000 avaliações por segundo e origem foi levantado para medir. Com ele ligado, o excesso vira `SERVFAIL`.
- A ponte ocupou 151 MB com 60 mil respostas em cache.
- A 1000 simultâneas, `dnsperf` com o buffer padrão perde até 4 % das respostas; com `-b 4096`, nenhuma.
- Numa rede real, o primeiro acesso a um nome custa ao menos o RTT do `t`-ésimo avaliador (linha "nome novo" acima).

## Provas reais

| Operação | Ciclos da zkVM | Geração | Verificação | Tamanho |
|---|---|---|---|---|
| Revogar | 2,7 milhões | 1807 s | 18 ms | 223 KB |
| Publicar | cerca de 9,5 milhões | cerca de 5750 s (1 h 36 min) | não medida à parte | não medido à parte |

O cenário inteiro da seção 13.3 foi percorrido com provas reais: publicar, finalizar, resolver, provar uma ausência,
revogar e receber `REVOKED`. A revogação foi concluída em outra execução, sobre a mesma rede reaberta do disco, porque
a primeira atingiu o limite de 2 h do ambiente.

Os tempos são **pessimistas**: compilações, testes e medições disputavam os mesmos 4 núcleos. A publicação levou 6295 s
de relógio, dos quais 546 s em pausa. Verificação e tamanho são os da revogação com o circuito anterior; todas as
operações produzem o mesmo tipo de recibo sucinto. Publicar em minutos exige GPU ou um provador dedicado, e isso
ainda não foi ensaiado.

## Ensaios adversariais (Tabela 7)

| Cenário | Verificado por |
|---|---|
| Dicionário offline sobre a base | tabela acima; `honest_publication_roundtrips` |
| Fragmento tVOPRF adulterado | `bad_partials_are_rejected`, `lying_nodes_cannot_deceive_a_client` |
| Grant válido em índice alheio | `valid_grant_cannot_write_foreign_names` |
| Primeira escrita sem autorização | `first_write_requires_a_grant` |
| Envelope adulterado ou replay | `every_public_field_is_bound`, `hostile_submissions_are_rejected` |
| Reuso de quota, escrita concorrente | `concurrent_updates_serialize`, `quota_and_time_limits` |
| Prova negativa forjada | `lying_nodes_cannot_deceive_a_client` |
| Tipo inexistente contra revogação | `publish_resolve_update_delete`, `revocation_and_transfer_of_a_zone` |
| Snapshot incompleto ou adulterado | `replicas_recover_from_disk_and_from_snapshot` |
| Indisponibilidade de avaliadores ou relays | `availability_thresholds`; tabela de perdas |
| Correlação lateral entre zonas | tabela de correlação |
| TLD ou domínio que assina pelo que não é seu | `only_holders_change_what_is_theirs`, `authority_flows_down_from_the_root` |
| Raiz e TLD fora do ar | `nothing_below_depends_on_the_servers_above_being_there`; `scripts/existing-dns.sh` |
| Assinatura de zona vencida | `expiry_ends_records_but_not_delegations` |
| Downgrade para DNS | `stub_speaks_dns_and_never_downgrades`; `scripts/existing-dns.sh`, com servidores de terceiros |
| Resposta em cache depois de mudar ou ser revogada | `bridge_caches_exactly_while_true` |
| Réplica que mente numa leitura homomórfica | `lying_nodes_cannot_deceive_a_client`, `pir::tests::homomorphic` |

## Modelo do adversário usado

- **Oráculos:** submete transações, lê qualquer nó e pede avaliações cegas dentro da quota.
- **Corrupção:** estática nos ensaios; até `t − 1` = 3 avaliadores e `f` = 1 validador. A troca proativa de parcelas
  é exercida, mas não há ensaio com adversário que se move entre períodos.
- **Tempo:** o observador do log enxerga alturas, isto é, resolução de um intervalo de checkpoint.

## O que não foi medido

- Rede real, muitos clientes simultâneos na rede de longa distância, ou bases com mais de 100 mil objetos.
- Vazamento de segredos em memória. Chaves usam `zeroize`, mas nenhum ensaio inspeciona a memória do processo.
- Tempo como canal lateral no relay. Só o volume foi avaliado.
- Auditoria externa: nenhuma foi feita. `cargo audit` e `govulncheck` não acusam falha conhecida que alcance o nó, o
  cliente ou o plugin; as exceções do primeiro, com o motivo de cada uma, estão em `.cargo/audit.toml`.

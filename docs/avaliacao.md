# Avaliação experimental

Medições pedidas pelas seções 12.2 e 15 da especificação. Servem para comparar escolhas e achar defeitos; **não**
demonstram maturidade nem superioridade sobre o DNS.

> **Estado:** as tabelas são do commit `fd43c91`. Depois delas, duas correções entraram no código: tamanho uniforme
> das leituras no relay e consulta a mais um nó quando outro demora. Elas afetam o modo oblíquo, as linhas com nós
> parados e a tabela de volume, e ainda não foram medidas de novo.

## Como reproduzir

```sh
cargo run --release -p ordns-eval -- all --samples 200      # tudo, menos provas reais
cargo run --release -p ordns-zkp --features prove --example prove_bench
scripts/real-proof-e2e.sh <ordns com --features prove> <diretório vazio>
```

**Máquina:** virtual, 4 núcleos Intel Xeon a 2,3 GHz, 15 GB de memória, Linux 6.18, sem GPU. Clientes, 14 nós e a
linha de base DNS dividem essa máquina, sem outra carga durante a medição.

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
**subestima muito os octetos** e um pouco a latência das leituras. Octetos são a carga de transporte, sem
cabeçalhos IP, UDP ou TCP.

## Latência

| Cenário | n | p50 ms [IC 95 %] | p95 ms | p99 ms | octetos/consulta | falhas |
|---|---|---|---|---|---|---|
| DNSSEC/UDP, a frio | 200 | 173.4 [172.6; 175.8] | 194.6 | 209.6 | 3184 | 0.0 % |
| DoH + DNSSEC, a frio | 200 | 248.9 [247.6; 251.1] | 264.4 | 274.7 | 5570 | 0.0 % |
| ORDNS, a frio | 200 | 565.7 [552.5; 572.0] | 821.4 | 874.6 | 63294 | 0.0 % |
| ORDNS oblíquo, a frio | 200 | 1254.0 [1216.8; 1309.6] | 1571.9 | 2576.4 | 157786 | 0.0 % |
| ORDNS privado (PIR), a frio | 100 | 842.2 [799.0; 891.2] | 1084.4 | 1208.0 | 84631 | 0.0 % |
| DNSSEC/UDP, nome novo | 200 | 174.4 [172.7; 174.7] | 180.6 | 194.8 | 3184 | 0.0 % |
| DoH + DNSSEC, nome novo | 200 | 171.1 [170.1; 172.2] | 183.8 | 199.7 | 3940 | 0.0 % |
| ORDNS, nome novo | 200 | 313.3 [295.1; 340.7] | 495.9 | 587.7 | 16617 | 0.0 % |
| ORDNS oblíquo, nome novo | 200 | 666.4 [653.3; 678.9] | 894.5 | 943.6 | 52389 | 0.0 % |
| ORDNS privado (PIR), nome novo | 100 | 527.9 [499.2; 547.7] | 684.2 | 779.8 | 36455 | 0.0 % |
| ORDNS, índice em cache | 200 | 261.7 [241.7; 270.8] | 397.4 | 472.4 | 10168 | 0.0 % |
| DNSSEC/UDP, resposta em cache | 200 | 0.0 [0.0; 0.0] | 0.0 | 0.0 | 0 | 0.0 % |
| DoH + DNSSEC, resposta em cache | 200 | 0.0 [0.0; 0.0] | 0.0 | 0.0 | 0 | 0.0 % |
| ORDNS, resposta em cache | 200 | 0.1 [0.1; 0.1] | 0.2 | 8.8 | 0 | 0.0 % |

- **A frio** inclui abrir conexões com avaliadores e leitores, obter o checkpoint de vários deles e avaliar a tVOPRF.
- **O custo do ORDNS é geográfico:** a quarta parcela da tVOPRF vem de um avaliador a 90 ms, e o checkpoint é
  conferido com mais de um leitor. Distribuir os comitês protege contra conluio e custa latência.
- **Com o modo oblíquo**, cada etapa soma relay e gateway. A frio, há ainda a emissão dos tokens cegos.

## Perdas e indisponibilidade (consultas a frio)

| Cenário | n | p50 ms [IC 95 %] | p95 ms | p99 ms | octetos/consulta | falhas |
|---|---|---|---|---|---|---|
| DNSSEC/UDP, 1 % de perda por sentido | 200 | 169.0 [167.3; 169.9] | 5172.7 | 5176.2 | 3210 | 0.0 % |
| ORDNS, 1 % de perda por sentido | 200 | 582.0 [569.6; 615.8] | 871.1 | 1170.8 | 62711 | 0.0 % |
| DNSSEC/UDP, 5 % de perda por sentido | 200 | 5163.4 [5160.2; 5164.7] | 15166.7 | 15171.6 | 3404 | 0.0 % |
| ORDNS, 5 % de perda por sentido | 200 | 751.0 [704.0; 813.9] | 1910.8 | 2675.9 | 62269 | 0.0 % |
| ORDNS sem os 3 avaliadores mais próximos | 200 | 850.4 [829.0; 886.2] | 1086.4 | 1137.6 | 56027 | 0.0 % |
| ORDNS, também sem 1 validador e 1 réplica | 200 | 3013.1 [1481.2; 3136.6] | 3697.2 | 3996.7 | 53390 | 0.0 % |
| ORDNS com 3 de 7 avaliadores (< t) | 16 | — | — | — | 55043 | 100.0 % |

- O hickory espera 5 s antes de repetir um datagrama perdido; daí os degraus de 5 s. É uma escolha dessa
  biblioteca, não do DNS.
- Abaixo do limiar o cliente falha, como deve: não há resposta parcial nem recuo para o DNS.

## Finalidade e propagação, checkpoint a cada 1 s

| Medida | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|
| publicação, do envio ao recibo de finalidade | 180 | 1379 | 2047 | 2312 |
| intervalo entre alturas consecutivas | 48 | 1150 | 1211 | 1220 |
| altura finalizada: do 1º nó a cada validador | 196 | 30 | 90 | 93 |
| altura finalizada: do 1º nó a cada réplica | 98 | 62 | 92 | 122 |

Publicações sem sucesso: 0.

## Finalidade e propagação, checkpoint a cada 5 s

| Medida | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|
| publicação, do envio ao recibo de finalidade | 61 | 4183 | 5667 | 5812 |
| intervalo entre alturas consecutivas | 7 | 5176 | 5228 | 5228 |
| altura finalizada: do 1º nó a cada validador | 32 | 29 | 91 | 175 |
| altura finalizada: do 1º nó a cada réplica | 16 | 62 | 81 | 81 |

Publicações sem sucesso: 0.

A publicação espera a próxima altura e atravessa três rodadas de votos. Com provas reais, soma-se o tempo de
gerá-las, que domina tudo (veja abaixo).

## Dicionário contra uma cópia integral da base

O dicionário contém todos os 128 nomes publicados (pior caso).

| Ataque | nomes confirmados | ritmo |
|---|---|---|
| ORDNS offline, só dados públicos | 0 de 128 | 64127 nomes/s (inúteis) |
| ORDNS online, com os avaliadores (controle) | 64 de 64 | 6.0 ms por nome, sujeito a quota |
| NSEC3 offline (SHA-1, 0 iterações) | 128 de 128 | 1038716 nomes/s por núcleo |

## O que o relay distingue pelo volume

| Consulta oblíqua | n | octetos no relay, média | mín. | máx. |
|---|---|---|---|---|
| nome existente | 60 | 49657 | 45687 | 54474 |
| nome inexistente | 60 | 48702 | 47808 | 52579 |

AUC de "existe" contra "não existe": 0.63 [0.52; 0.75] (0,50 = nenhuma informação).

## Correlação temporal entre objetos da mesma zona

24 zonas, 4 nomes cada, início uniforme numa janela de 20 s. O observador vê o log público e pontua cada par de objetos pela proximidade das alturas.

| Publicação | AUC [IC 95 %] | vantagem (máx. TPR−FPR) [IC 95 %] |
|---|---|---|
| imediata | 1.00 [1.00; 1.00] | 1.00 [1.00; 1.00] |
| com atraso aleatório de até 40 s | 0.54 [0.50; 0.59] | 0.10 [0.04; 0.19] |

- **Dicionário.** Nada computável com dados públicos chega aos índices. O controle online mostra o preço da
  definição do sistema: quem pode resolver um nome pode testá-lo, só que um por vez e sujeito a quota.
- **Correlação temporal.** Publicar tudo de uma vez entrega quais objetos são da mesma zona. O atraso aleatório
  reduz a vantagem, sem eliminá-la, e só quando o atraso é comparável ao intervalo entre publicações alheias.
- **Volume no relay.** A medição deu AUC 0,63 [0,52; 0,75]: respostas negativas eram menores, porque o
  envelope traz a prova. Com provas reais a diferença seria evidente. O gateway passou a completar toda leitura
  até um tamanho comum (256 KB com RISC Zero). A tabela acima é **anterior** à correção. O preço é banda.

## Provas reais

| Operação | Ciclos da zkVM | Geração | Verificação | Tamanho |
|---|---|---|---|---|
| Revogar (circuito v1) | 2,7 milhões | 1616 s, com a máquina ocupada | 18 ms | 223 KB |
| Publicar (circuito v2) | cerca de 9,5 milhões (v1) | medição em andamento | — | — |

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
| Downgrade para DNS | `stub_speaks_dns_and_never_downgrades` |

## Modelo do adversário usado

- **Oráculos:** submete transações, lê qualquer nó e pede avaliações cegas dentro da quota.
- **Corrupção:** estática nos ensaios; até `t − 1` = 3 avaliadores e `f` = 1 validador. A troca proativa de parcelas
  é exercida, mas não há ensaio com adversário que se move entre períodos.
- **Tempo:** o observador do log enxerga alturas, isto é, resolução de um intervalo de checkpoint.

## O que não foi medido

- Rede real, muitos clientes simultâneos ou bases grandes. O PIR, por exemplo, cresce linearmente com a base.
- Vazamento de segredos em memória. Chaves usam `zeroize`, mas nenhum ensaio inspeciona a memória do processo.
- Tempo como canal lateral no relay. Só o volume foi avaliado.
- Auditoria externa: nenhuma foi feita.

# ORDNS

**Oblivious Replicated Domain Name System**: implementação em Rust do perfil experimental v0.1 da
especificação *ORNS: Resolução de Nomes com Replicação Oblíqua e Estado Verificável* (21/12/2026).

O namespace e as autoridades de registro continuam os de sempre. O que muda é a infraestrutura: réplicas
guardam o estado completo sem conseguir ler nomes, tipos, valores ou a que zona cada objeto pertence, e
clientes não precisam confiar em nenhuma delas.

> **Pesquisa, não produção.** Nada aqui foi auditado, e a própria especificação ainda não tem redução de
> segurança para a tVOPRF nem para o predicado NIZK. Veja [Limites](#limites).

## Experimentar

Requer Rust estável recente e um compilador C.

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
export ORDNS_INSECURE_LAB_PROOFS=true          # provas instantâneas e forjáveis; ver abaixo

ordns devnet init --insecure-lab-proofs        # 7 avaliadores, 4 validadores, 2 réplicas, relay, gateway
ordns devnet run &

# Titular pede a zona; a autoridade de registro (AR) emite a credencial
ordns zone init empresa.json empresa.example
ordns registrar issue empresa.json.request --out grant.json
ordns zone install empresa.json grant.json

ordns zone set empresa.json api.empresa.example "A 300 192.0.2.10" "TXT 60 olá"
ordns zone set empresa.json www.empresa.example "CNAME 300 api.empresa.example"

ordns resolve www.empresa.example A
ordns resolve www.empresa.example A --oblivious --private   # via relay OHTTP, com leitura homomórfica
ordns stub --listen 127.0.0.1:5353 &                        # DNS comum: dig @127.0.0.1 -p 5353 ...
ordns registrar revoke empresa.example
```

`scripts/independent-network.sh target/release/ordns` mostra o caso sério: operadores que não confiam uns nos
outros fundam uma rede, renovam a chave dos avaliadores e recuperam uma zona roubada.

### Usar com o DNS que você já tem

`ordns bridge` põe uma réplica verificada atrás de DNS comum, e `ordns connect unbound|bind|powerdns|knot|dnsmasq|coredns`
imprime a configuração para o seu resolvedor atual. `ordns zone sync` publica a partir do servidor autoritativo atual,
por transferência de zona. Há também um plugin de CoreDNS. Veja [`docs/adocao.md`](docs/adocao.md).

### Uma rede entre operadores independentes

Ninguém chega a ver segredos alheios: só os arquivos `.public` circulam.

1. Cada operador cria seu nó: `ordns node-init validator meu-no.json --listen ... --advertise ...`.
2. Os avaliadores geram a chave global em conjunto: `ordns ceremony seat`, `plan` e `run`. Todos devem ver o
   mesmo número de plano. Quem trapaceia é apontado pelo índice, e a cerimônia recomeça sem ele.
3. `ordns keygen` cria chaves de governança; `ordns registrar init`, a chave de uma AR.
4. `ordns found` monta o gênese e o `directory.json`. A confiança na rede começa por esse arquivo.
5. Cada um roda `ordns node meu-no.json`.

Mudanças posteriores são propostas assinadas pelo limiar de governança: `ordns governance set-evaluators`,
`set-validators`, `set-governance`, `admit-issuer`, `remove-issuer` e `migrate-scope` gravam `proposal.json` se
faltarem assinaturas, e `ordns governance sign` acrescenta as demais. Avaliadores acompanham o manifesto e apagam
sozinhos as parcelas substituídas.

### Privacidade ajustável

| Opção | Efeito |
|---|---|
| `--oblivious` | Relay e gateway OHTTP, com tokens cegos no lugar do endereço para limitar avaliações |
| `--private` | Leitura homomórfica: a réplica calcula a resposta cifrada sem conhecer a pergunta nem o resultado |
| `--private=two-server` | PIR de dois servidores: mais barato, mas supõe que as duas réplicas não conspiram |
| `--max-delay 600` | Atraso aleatório antes de publicar, contra correlação temporal |
| `ordns cover --submissions` | Tráfego de cobertura em intervalos aleatórios |
| `--cache-key /outro/volume/k` | Chave do cache local cifrado fora do disco do cache |

O gateway junta submissões numa janela e as solta embaralhadas. Com `ORDNS_PASSPHRASE` definida, os arquivos
secretos (nós, zonas, AR, governança) são gravados cifrados com Argon2id e AES-256-GCM-SIV.

#### Criptografia homomórfica

A réplica avalia a seleção sobre o estado inteiro com a chave pública do cliente (BFV, parâmetros do SealPIR, 128 bits de
segurança). Ela não aprende o objeto lido, nem se algo foi encontrado, e basta **uma** réplica, sem supor que duas não
conspirem. O resultado é um trecho da árvore autenticada, que o cliente confere contra a raiz finalizada: uma réplica
que minta é descoberta. A chave é nova a cada leitura, para que consultas não sejam ligadas entre si.

O preço: cada leitura toca a base inteira. O cliente envia de 0,7 a 1,2 MB, e o servidor gasta de décimos de segundo a
alguns segundos, conforme a base ([medições](docs/avaliacao.md)). As réplicas a oferecem até `homomorphic_mib` de memória
(1 GiB por padrão, dezenas de milhares de objetos); acima disso recusam, e o cliente falha em vez de ler às claras. Ela
protege a **leitura**: quem avalia nomes já recebe só pontos cegos, e `--oblivious` esconde o endereço.

### Provas de conhecimento zero reais

Sem `--insecure-lab-proofs`, a rede exige provas da zkVM RISC Zero. Todos os nós sabem **verificá-las**; para
**gerá-las** (publicar e revogar) compile com:

```sh
cargo build --release --features prove         # compila kernels C++: reserve dezenas de minutos
```

Medido em uma máquina virtual de 4 núcleos (Xeon a 2,3 GHz), sem GPU:

| Operação | Ciclos da zkVM | Geração | Verificação | Tamanho |
|---|---|---|---|---|
| Revogar | 2,7 milhões | cerca de 27 min | 18 ms | 223 KB |
| Publicar | 9,5 milhões | ainda não medida | ainda não medida | ainda não medido |

O tempo de revogação é pessimista: a máquina compilava e testava outras coisas durante a medição.

O modo de laboratório confere a mesma relação no publicador e assina o resultado com uma chave pública e
conhecida. Ele não vaza credenciais, mas qualquer um pode forjá-lo. Um nó só o aceita com opção explícita.

## Organização

| Caminho | Conteúdo |
|---|---|
| `crates/ordns-core` | Núcleo determinístico: nomes, CBOR estrito, tVOPRF, DKG, registros, árvore de Merkle esparsa, manifesto e a relação `R(u, w)` |
| `guest` | Programa provado em zero-knowledge: chama `ordns_core::relation::run`, o mesmo código usado nativamente |
| `crates/ordns-zkp` | Provadores e verificadores; ELF do guest e seu image ID |
| `crates/ordns-eval` | Medições sob rede de longa distância emulada; resultados em [`docs/avaliacao.md`](docs/avaliacao.md) |
| `vectors` | Vetores de teste para outras implementações, conferidos por um teste |
| `crates/ordns-node` | Estado, consenso, armazenamento, QUIC, papéis da rede, cliente, stub DNS, ponte e o binário `ordns` |
| `plugins/coredns` | Plugin do CoreDNS |

## Da especificação ao código

| Seção | Onde |
|---|---|
| 3.2 Nomes canônicos e CBOR determinístico | `name.rs`, `cbor.rs` |
| 4 Credenciais, emissores | `publish.rs`, `zone.rs` (`Registrar`) |
| 5 tVOPRF 4 de 7, DLEQ, derivações, tokens | `tvoprf.rs`, conferido com os vetores da RFC 9497; `tokens.rs` |
| 6 `Record`, `Envelope`, preenchimento, AES-256-GCM-SIV | `types.rs`, `record.rs` |
| 7 Relação NIZK e quotas | `relation.rs` |
| 8 Mapas autenticados, checkpoints, BFT, snapshots | `smt.rs`, `log.rs`, `state.rs`, `consensus.rs`, `node.rs` |
| 9 Resolução, OHTTP, lotes, cobertura, PIR, stub | `client.rs`, `batch.rs`, `roles.rs`, `pir.rs`, `stub.rs`, `bridge.rs` |
| 10 Revogação, recuperação, rotação, DKG em rede | `relation.rs`, `zone.rs`, `dkg.rs`, `ceremony.rs`, `setup.rs`, `manifest.rs` |
| 12.2 e 15 Avaliação experimental | `ordns-eval`, `docs/avaliacao.md` |
| Tabela 7 Ensaios adversariais | `ordns-core/tests`, `ordns-node/tests` |

### Decisões onde a especificação deixa margem

- **NIZK:** zkVM RISC Zero (alternativa admitida na seção 7.2) em vez de circuito PLONK. Dispensa SRS. As
  equações de grupo são verificadas em lote dentro da prova, o que reduziu o custo de 30,1 para 9,5 milhões
  de ciclos sem alterar a relação.
- **Consenso:** Tendermint, com o certificado de prevotes levado dentro da proposta. A especificação pede
  finalidade determinística "como HotStuff".
- **Mudança de configuração:** manifesto assinado pela governança anterior e finalizado pelos validadores
  anteriores; vale a partir da altura seguinte.
- **Revogado não é inexistente:** o cliente devolve o erro `REVOKED`, e o stub, `SERVFAIL`.
- **Validade máxima de credenciais (400 dias):** imposta dentro da prova. É o que permite aos validadores
  esquecer uma revogação sem conhecer a credencial: depois desse prazo, ela não valeria de qualquer modo.
- **Propagação:** cada altura é empurrada a quatro vizinhos sorteados entre os nós do diretório e os descobertos
  na rede; a consulta periódica cobre o que se perder. Dados inválidos silenciam a origem por um minuto.
- **Métodos além da Tabela 6:** `MANIFESTS`, `REVOCATIONS`, `LOG_CONSISTENCY`, `SNAPSHOT_MANIFEST`, `PIR_*`,
  `ANNOUNCE`, `PEERS`, `TOKENS`, `COVER`, `CEREMONY`.

## Limites

- **O tamanho da prova domina o log.** Cada publicação leva 223 KB. O envelope guarda só o resumo da prova, então
  leituras e snapshots ficam leves, mas o log de transações, que permite auditar tudo, cresce nesse ritmo.
- **Conhecimento zero depende do RISC Zero.** Usa-se só o recibo sucinto, porque o composto revelaria o número
  de segmentos e resumos da memória intermediária. O tempo de geração da prova é um canal lateral local.
- **Cerimônias abortam em vez de se curar:** o participante desonesto é identificado, e os demais recomeçam sem
  ele. Não há fase de queixas que termine a mesma cerimônia.
- **Sem HSM:** chaves ficam em arquivos com permissão 0600, opcionalmente cifrados por senha.
- **A lista de revogações é baixada inteira** quando muda, e não por diferenças.
- **Cobertura e atraso dependem de uso:** com poucos publicadores, um lote esconde pouco. O tempo até o recibo e o
  volume total ainda são visíveis para quem observa o cliente.
- **Fora da v0.1 por decisão da própria especificação:** delegação, curingas, SRV, NAPTR e DNAME.
- **Leituras privadas são lineares:** cada consulta percorre a base inteira, com uma réplica ou com duas.
- **A biblioteca homomórfica (`fhe`) não foi auditada.** Uma réplica maliciosa pode estragar respostas escolhidas e
  observar se o cliente tenta de novo; a conferência detecta a mentira, mas a nova tentativa é visível.
- **A ponte vê as consultas** de quem a usa por DNS comum, como todo resolvedor.

## Desenvolvimento

```sh
cargo test --workspace                         # inclui redes completas sobre QUIC
scripts/existing-dns.sh target/release/ordns /tmp/ensaio     # com BIND, Unbound, PowerDNS… de verdade
cargo run --release -p ordns-eval -- all       # medições; alguns minutos
cargo run --release -p ordns-zkp --features prove --example prove_bench
UPDATE_VECTORS=1 cargo test -p ordns-core --test vectors
guest/build.sh && UPDATE_GUEST_ID=1 cargo test -p ordns-zkp --test image_id
```

O último comando só é necessário ao mudar código usado pelo guest. O image ID faz parte do manifesto: mudá-lo
é uma mudança de protocolo.

## Licença

MIT

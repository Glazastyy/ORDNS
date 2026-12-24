# ORDNS

**Oblivious Replicated Domain Name System**: sistema de nomes em Rust, com criptografia de ponta a ponta entre quem
administra um domínio e quem o consulta. Partiu do perfil experimental v0.1 da especificação *ORNS: Resolução de Nomes
com Replicação Oblíqua e Estado Verificável* (21/12/2026) e acrescentou a ela a hierarquia de delegação do DNS.

A autoridade desce como hoje: a raiz autoriza os TLDs, cada TLD autoriza os donos dos domínios, e cada dono administra o
seu e pode delegar subdomínios. Os servidores guardam e entregam dados assinados e cifrados, e não têm chave que
permita alterá-los. O cliente confere tudo, venha de quem vier.

> **Pesquisa, não produção.** Nada aqui foi auditado, e a própria especificação ainda não tem redução de
> segurança para a tVOPRF nem para o predicado NIZK. Veja [Limites](#limites).

## Experimentar

Requer Rust estável recente e um compilador C.

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
export ORDNS_INSECURE_LAB_PROOFS=true          # provas instantâneas e forjáveis; ver abaixo

ordns devnet init --insecure-lab-proofs        # raiz (4 validadores), TLD `example` com 2 servidores, e o resto
ordns devnet run &

# 1. O dono do TLD `net` cria a chave dele e pede a autorização. A raiz concede.
ordns node-init zones tld.node --listen 127.0.0.1:4901 --directory devnet/directory.json
ordns zone init net.json net --server tld.node.public
ordns server admit tld.node net.json.request
ordns node tld.node &
ordns root delegate net.json.request
ordns zone publish net.json

# 2. O dono de `glazastov.net` faz o mesmo com o TLD
ordns node-init zones meu.node --listen 127.0.0.1:4902 --directory devnet/directory.json
ordns zone init glazastov.json glazastov.net --server meu.node.public
ordns server admit meu.node glazastov.json.request
ordns node meu.node &
ordns zone delegate net.json glazastov.json.request

# 3. Daí em diante ele publica sozinho, direto nos servidores dele
ordns zone set glazastov.json www.glazastov.net "A 300 192.0.2.7" "HTTPS 300 1 . alpn=h2"
ordns zone load glazastov.json arquivo-mestre.txt           # ou uma zona inteira, no formato do BIND

ordns resolve www.glazastov.net A
ordns zone show glazastov.net                               # quem tem a autoridade, conferido desde a raiz
ordns stub &                                                # DNS comum: dig @127.0.0.1 -p 5853 ...
```

Um subdomínio é delegado do mesmo modo, do dono do domínio para outra pessoa: `ordns zone init loja.json
loja.glazastov.net ...` e `ordns zone delegate glazastov.json loja.json.request`.

`scripts/independent-network.sh target/release/ordns` mostra o caso sério: operadores que não confiam uns nos
outros fundam uma rede, renovam a chave dos avaliadores e recuperam uma zona roubada.

## Hierarquia

| Quem | Assina | Servidores |
|---|---|---|
| Raiz | a lista de TLDs: chave e servidores de cada um | validadores finalizam a lista; réplicas a copiam |
| TLD | a autorização de cada domínio: chave e servidores do dono | os do TLD |
| Dono do domínio | os próprios registros e as delegações de subdomínios | os do dono, ou de quem ele contratar |
| Resolvedor público (como 1.1.1.1) | nada | copia e entrega o que os outros assinaram, com a prova |

- **Só a raiz usa consenso.** Publicar um registro é assinar a versão nova da zona e mandá-la aos servidores dela: uma
  ida e volta. Autorizar um TLD leva por volta de 1,3 s ([medições](docs/avaliacao.md#hierarquia)).
- **Mudanças são percebidas em uns 2 s**, e não ao fim do TTL. Quem tem respostas em cache pergunta às zonas em uso, em
  lote, se há versão nova.
- **`ordns node-init resolver`** cria um resolvedor público. `ordns resolve --resolver` pergunta a ele e confere a cadeia
  de assinaturas desde a raiz, então ele não consegue inventar uma resposta.
- **Troca de chave:** `ordns zone rotate`, novo pedido ao pai, e `ordns zone retire` depois que vencer o TTL da delegação
  antiga.
- **Nomes escondidos dos próprios servidores:** `ordns zone init --evaluator ...` divide entre avaliadores a chave que
  leva de um nome ao índice dele. Sem isso, os índices podem ser calculados por quem conhece o domínio.

### Quando a raiz ou o TLD caem

Quem já resolveu um domínio guarda em disco as chaves e os servidores da raiz até ele. Se a raiz, o TLD ou os dois
param, as consultas seguem indo direto aos servidores do domínio, inclusive para nomes nunca consultados e para
registros alterados depois da queda. Isso vale também após reiniciar, e o dono continua publicando. As delegações não
perdem o efeito por falta de renovação; só uma versão mais nova, assinada por quem tem a chave, as substitui.

Para um domínio que o cliente **nunca** viu, ele precisa de alguém que tenha a delegação: o TLD ou um resolvedor público.
Se o servidor do próprio domínio cair, valem as cópias em outros servidores e resolvedores, até vencer a assinatura da
zona (14 dias, renovada por `ordns zone renew --every`).

### Tipos de registro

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

### Portas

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

### DoT, DoH e DoQ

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

### Usar com o DNS que você já tem

`ordns bridge` põe um resolvedor verificado atrás de DNS comum, e `ordns connect unbound|bind|powerdns|knot|dnsmasq|coredns`
imprime a configuração para o seu resolvedor atual. `ordns zone sync` publica a partir do servidor autoritativo atual,
por transferência de zona. Há também um plugin de CoreDNS. Veja [`docs/adocao.md`](docs/adocao.md).

## Modo opaco

É o modo da especificação original, para namespaces fora da hierarquia. Ali todas as réplicas guardam tudo e ninguém
descobre nomes, valores ou de quem é cada objeto. Em troca, cada mudança passa pelo consenso e leva uma prova de
conhecimento zero, que demora a ser gerada. Um escopo opaco tem precedência sobre um TLD de mesmo nome.

```sh
ordns opaque init empresa.json empresa.opaque
ordns registrar issue empresa.json.request --out grant.json     # a autoridade de registro (AR) emite a credencial
ordns opaque install empresa.json grant.json
ordns opaque set empresa.json api.empresa.opaque "A 300 192.0.2.10"
ordns resolve api.empresa.opaque A --oblivious --private        # via relay OHTTP, com leitura homomórfica
ordns registrar revoke empresa.opaque
```

### Uma rede entre operadores independentes

Ninguém chega a ver segredos alheios: só os arquivos `.public` circulam.

1. Cada operador cria seu nó: `ordns node-init validator meu-no.json --listen ... --advertise ...`.
2. Os avaliadores geram a chave global em conjunto: `ordns ceremony seat`, `plan` e `run`. Todos devem ver o
   mesmo número de plano. Quem trapaceia é apontado pelo índice, e a cerimônia recomeça sem ele.
3. `ordns keygen` cria chaves de governança; `ordns registrar init`, a chave de uma AR.
4. `ordns found` monta o gênese e o `directory.json`. A confiança na rede começa por esse arquivo.
5. Cada um roda `ordns node meu-no.json`.
6. `ordns root delegate` autoriza os TLDs. Se a governança exige mais assinaturas, a mudança fica em
   `root-change.json`, e `ordns root sign` acrescenta as que faltam.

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

Serve às zonas da hierarquia e ao modo opaco. A réplica avalia a seleção sobre a zona ou o estado inteiro com a chave pública do cliente (BFV, parâmetros do SealPIR, 128 bits de
segurança). Ela não aprende o objeto lido, nem se algo foi encontrado, e basta **uma** réplica, sem supor que duas não
conspirem. O resultado é um trecho da árvore autenticada, que o cliente confere contra a raiz finalizada: uma réplica
que minta é descoberta. A chave é nova a cada leitura, para que consultas não sejam ligadas entre si.

O preço: cada leitura toca a base inteira. O cliente envia de 0,7 a 1,2 MB, e o servidor gasta de décimos de segundo a
alguns segundos, conforme a base ([medições](docs/avaliacao.md)). As réplicas a oferecem até `homomorphic_mib` de memória
(1 GiB por padrão, dezenas de milhares de objetos); acima disso recusam, e o cliente falha em vez de ler às claras. Ela
protege a **leitura**: quem avalia nomes já recebe só pontos cegos, e `--oblivious` esconde o endereço.

### Provas de conhecimento zero reais

Só o modo opaco as usa. Sem `--insecure-lab-proofs`, a rede exige provas da zkVM RISC Zero. Todos os nós sabem **verificá-las**; para
**gerá-las** (publicar e revogar) compile com:

```sh
cargo build --release --features prove         # compila kernels C++: reserve dezenas de minutos
```

Medido em uma máquina virtual de 4 núcleos (Xeon a 2,3 GHz), sem GPU:

| Operação | Ciclos da zkVM | Geração | Verificação | Tamanho |
|---|---|---|---|---|
| Revogar | 2,7 milhões | cerca de 30 min | 18 ms | 223 KB |
| Publicar | 9,5 milhões | cerca de 1 h 36 min | — | — |

Os tempos são pessimistas: a máquina compilava e testava outras coisas durante a medição.

O modo de laboratório confere a mesma relação no publicador e assina o resultado com uma chave pública e
conhecida. Ele não vaza credenciais, mas qualquer um pode forjá-lo. Um nó só o aceita com opção explícita.

## Organização

| Caminho | Conteúdo |
|---|---|
| `crates/ordns-core` | Núcleo determinístico: nomes, CBOR estrito, tVOPRF, DKG, registros, árvores autenticadas, tipos de registro, hierarquia, manifesto e a relação `R(u, w)` |
| `guest` | Programa provado em zero-knowledge: chama `ordns_core::relation::run`, o mesmo código usado nativamente |
| `crates/ordns-zkp` | Provadores e verificadores; ELF do guest e seu image ID |
| `crates/ordns-eval` | Medições sob rede de longa distância emulada; resultados em [`docs/avaliacao.md`](docs/avaliacao.md) |
| `vectors` | Vetores de teste para outras implementações, conferidos por um teste |
| `crates/ordns-node` | Estado, consenso, armazenamento, QUIC, papéis da rede, zonas, resolvedor, cliente, stub DNS, ponte e o binário `ordns` |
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
| Além dela: hierarquia, tipos de registro | `hierarchy.rs`, `trie.rs`, `rdata.rs`; `domain.rs` (dono), `zones.rs` (servidor), `resolver.rs` |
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
- **Abaixo da raiz não há consenso.** O dono de uma zona pode assinar duas versões diferentes e mostrar uma a cada
  público. O cliente detecta a volta a uma versão antiga e a assinatura vencida, mas não essa divergência.
- **Os servidores de uma zona sabem de que zona são os objetos** que guardam, quantos são e quando mudam. No modo opaco,
  não. O resolvedor público sabe quais nomes lhe perguntam.
- **O primeiro uso depende de alguém no ar:** sem raiz, sem TLD e sem resolvedor público, um cliente sem memória não
  tem por onde começar.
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

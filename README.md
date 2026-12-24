# ORDNS

[![CI](https://github.com/Glazastyy/ORDNS/actions/workflows/ci.yml/badge.svg)](https://github.com/Glazastyy/ORDNS/actions/workflows/ci.yml)

[Site](https://ordns.org/pt) · [English](README.en.md)

ORDNS (*Oblivious Replicated Domain Name System*) é um sistema de nomes de domínio escrito em Rust. A autoridade é
delegada como no DNS: a raiz autoriza os TLDs, cada TLD autoriza os donos dos domínios, e cada dono administra o seu. A
diferença está no que os servidores recebem: zonas cifradas e assinadas pelo dono, que eles entregam mas não conseguem
alterar. O cliente confere a cadeia de assinaturas desde a raiz.

> **Versão 0.1, experimental.** O código não foi auditado e não existe rede pública em operação. Não use em produção.

## O que ele faz

- **Continua resolvendo sem a raiz e sem o TLD.** O cliente guarda as delegações que já conferiu, e o dono continua
  publicando mudanças.
- **Publica em uma ida e volta** aos servidores da zona. Resolvedores em uso percebem a mudança em cerca de 2 segundos,
  sem esperar o TTL ([medições](docs/avaliacao.md#hierarquia), em rede emulada).
- **Aceita resolvedores públicos** no papel do 1.1.1.1: eles copiam e entregam o que os outros assinaram, com as provas.
- **Entende 88 tipos de registro**, curingas, tipos desconhecidos (RFC 3597) e ALIAS, que pode ficar na raiz do domínio.
- **Funciona com o DNS que já existe:** ponte para Unbound, BIND, PowerDNS, Knot, dnsmasq e CoreDNS, sincronização a
  partir do servidor autoritativo atual, e atendimento por DNS comum, DoT, DoH e DoQ.
- **Pode esconder a consulta dos servidores**, com OHTTP e leitura homomórfica.

## Experimentar

É preciso ter Rust estável recente e um compilador C. Tudo abaixo roda em um só computador, em Linux.

```sh
git clone https://github.com/Glazastyy/ORDNS && cd ORDNS
cargo build --release -p ordns-node
export PATH="$PWD/target/release:$PATH"
export ORDNS_INSECURE_LAB_PROOFS=true          # provas de teste, que podem ser forjadas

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

ordns resolve www.glazastov.net A
ordns zone show glazastov.net                  # quem tem a autoridade, conferido desde a raiz

# 4. E o DNS comum também resolve
ordns stub &
dig @127.0.0.1 -p 5853 www.glazastov.net
```

Um subdomínio é delegado do mesmo modo, do dono do domínio para outra pessoa: `ordns zone init loja.json
loja.glazastov.net ...` e `ordns zone delegate glazastov.json loja.json.request`.

## Documentação

| Documento | Conteúdo |
|---|---|
| [Hierarquia, registros e portas](docs/hierarquia.md) | Quem assina o quê, queda da raiz, ALIAS, portas padrão, DoT, DoH e DoQ |
| [Adotar sem trocar o DNS atual](docs/adocao.md) | Ponte, configuração de cada resolvedor, plugin do CoreDNS, sincronização de zonas |
| [Modo opaco](docs/modo-opaco.md) | Zonas cujos nomes nem as réplicas conhecem, criptografia homomórfica, provas de conhecimento zero |
| [Avaliação](docs/avaliacao.md) | Medições e como repeti-las |
| [Da especificação ao código](docs/especificacao.md) | Onde está cada parte, e decisões de projeto |

O [site](https://ordns.org/pt) traz a mesma matéria em forma de referência, em português e inglês.

## Limites

- **Sem auditoria nem demonstração formal.** A função pseudoaleatória com limiar e a relação provada ainda não têm redução
  de segurança, e a biblioteca de criptografia homomórfica também não foi auditada.
- **Sem uso real.** Tudo foi testado em uma máquina, com rede local ou emulada.
- **O servidor pode adivinhar nomes.** Por padrão, quem conhece o domínio pode testar nomes prováveis, como `www`, e ler os
  registros dos que acertar. Zonas criadas com avaliadores (`--evaluator`) impedem isso, ao custo de uma ida e volta a
  mais na primeira consulta a cada nome. O servidor sempre sabe quantos objetos guarda e quando mudam.
- **Abaixo da raiz não há consenso.** O dono de uma zona pode assinar duas versões e mostrar uma a cada público. O cliente
  detecta a volta a uma versão antiga e a assinatura vencida, mas não essa divergência.
- **O primeiro uso depende de alguém no ar.** Sem raiz, TLD nem resolvedor público, um cliente sem memória não tem por
  onde começar.
- **A ponte vê as consultas** de quem a usa por DNS, cifrado ou não, e ainda não limita o ritmo por origem.
- **Publicar no modo opaco é demorado:** cerca de 1 h 36 min por prova, em 4 núcleos. A hierarquia não usa essas provas.
  Os demais limites desse modo estão [no documento dele](docs/modo-opaco.md#limites).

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

## Desenvolvimento

```sh
cargo test --workspace                         # inclui redes completas sobre QUIC
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
scripts/existing-dns.sh target/release/ordns /tmp/ensaio     # com BIND, Unbound, PowerDNS… de verdade
scripts/independent-network.sh target/release/ordns /tmp/rede    # operadores que não confiam uns nos outros
cargo run --release -p ordns-eval -- all       # medições; alguns minutos
```

Mudar código usado pelo programa de prova muda também o image ID, que faz parte do manifesto da rede. Nesse caso:
`guest/build.sh && UPDATE_GUEST_ID=1 cargo test -p ordns-zkp --test image_id`. Vetores de teste para outras
implementações estão em `vectors` e são regravados com `UPDATE_VECTORS=1 cargo test -p ordns-core --test vectors`.

## Contribuir

Issues e pull requests são bem-vindos, em português ou inglês. O que mais ajuda agora: crítica do modelo de segurança e
da construção com limiar, análise dos metadados que ainda aparecem, e a opinião de quem administra DNS. Falhas de
segurança seguem o caminho descrito em [SECURITY.md](SECURITY.md).

## Licença

[MIT](LICENSE)

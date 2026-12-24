# Modo opaco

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

## Uma rede entre operadores independentes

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

## Privacidade ajustável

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

### Criptografia homomórfica

Serve às zonas da hierarquia e ao modo opaco. A réplica avalia a seleção sobre a zona ou o estado inteiro com a chave pública do cliente (BFV, parâmetros do SealPIR, 128 bits de
segurança). Ela não aprende o objeto lido, nem se algo foi encontrado, e basta **uma** réplica, sem supor que duas não
conspirem. O resultado é um trecho da árvore autenticada, que o cliente confere contra a raiz finalizada: uma réplica
que minta é descoberta. A chave é nova a cada leitura, para que consultas não sejam ligadas entre si.

O preço: cada leitura toca a base inteira. O cliente envia de 0,7 a 1,2 MB, e o servidor gasta de décimos de segundo a
alguns segundos, conforme a base ([medições](avaliacao.md)). As réplicas a oferecem até `homomorphic_mib` de memória
(1 GiB por padrão, dezenas de milhares de objetos); acima disso recusam, e o cliente falha em vez de ler às claras. Ela
protege a **leitura**: quem avalia nomes já recebe só pontos cegos, e `--oblivious` esconde o endereço.

## Provas de conhecimento zero reais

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
- **Leituras privadas são lineares:** cada consulta percorre a base inteira, com uma réplica ou com duas.
- **A biblioteca homomórfica (`fhe`) não foi auditada.** Uma réplica maliciosa pode estragar respostas escolhidas e
  observar se o cliente tenta de novo; a conferência detecta a mentira, mas a nova tentativa é visível.

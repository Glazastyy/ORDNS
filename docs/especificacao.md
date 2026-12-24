# Da especificação ao código

O ORDNS partiu do perfil experimental v0.1 da especificação *ORNS: Resolução de Nomes com Replicação Oblíqua e Estado
Verificável* (21/12/2026). Ela corresponde ao [modo opaco](modo-opaco.md). A hierarquia, os tipos de registro e a ponte
foram acrescentados depois.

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

## Decisões onde a especificação deixa margem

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

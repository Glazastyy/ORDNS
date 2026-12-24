//! What a private read costs as the state grows, without any network.

use crate::stats;
use anyhow::Result;
use ordns_core::cbor::Bytes;
use ordns_core::hash::{sha256, ZERO};
use ordns_core::smt::{Smt, RECORDS};
use ordns_core::types::Envelope;
use ordns_node::pir::{self, Buckets, Encoded, HeQuery, Layout};
use std::sync::Arc;
use std::time::Instant;

fn state(n: u64) -> Smt<Arc<Envelope>> {
    let mut m = Smt::new(&RECORDS);
    for i in 0..n {
        let index = sha256(&i.to_be_bytes());
        let e = Arc::new(Envelope {
            version: 1,
            suite_id: 1,
            network_id: "orns-lab".into(),
            generation: 1,
            index,
            serial: 1,
            previous_hash: ZERO,
            expires_bucket: 0,
            nonce: [0; 12],
            // As random as a real one, to anybody without the key.
            ciphertext: Bytes(
                (0..33).flat_map(|j| sha256(&[&index[..], &[j]].concat())).take(1040).collect(),
            ),
            quota_epoch: 0,
            nullifier: index,
            anchor_height: 0,
            proof_hash: index,
        });
        m.insert(index, e.digest(), e);
    }
    m
}

fn median<T>(mut f: impl FnMut() -> Result<T>) -> Result<f64> {
    let mut v = vec![];
    for _ in 0..15 {
        let t = Instant::now();
        std::hint::black_box(f()?);
        v.push(t.elapsed().as_secs_f64() * 1e3);
    }
    v.sort_by(f64::total_cmp);
    Ok(stats::percentile(&v, 0.5))
}

pub fn run() -> Result<()> {
    println!("\n### Leitura privada conforme a base cresce\n");
    println!("| Objetos | baldes × octetos | modo | servidor ms | cliente ms | envio KB | resposta KB | memória MB | preparo s |");
    println!("|---|---|---|---|---|---|---|---|---|");
    for n in [1_000, 10_000, 100_000] {
        let s = state(n);
        let b = Buckets::new(&s);
        let l = Layout::verify(b.cut.clone(), b.row as u64, &s.root())?;
        let index = sha256(&7u64.to_be_bytes());
        let (count, j) = (l.buckets(), l.bucket(&index));
        let kb = |n: usize| n as f64 / 1e3;

        let (x, y) = pir::query(count, j);
        let (a, z) = (pir::answer(&b, &x)?, pir::answer(&b, &y)?);
        let server = median(|| Ok(pir::answer(&b, &x)?))?;
        let client = median(|| {
            let _ = pir::query(count, j);
            let row = pir::recover(a.clone(), &z, l.row)?;
            anyhow::ensure!(l.open(&index, &row)?.is_some());
            Ok(())
        })?;
        println!(
            "| {n} | {count} × {} | dois servidores | {server:.1} em cada | {client:.1} | {:.1} | {:.0} | 0 | 0 |",
            l.row,
            kb(x.len() + y.len()),
            kb(a.len() + z.len())
        );

        let t = Instant::now();
        let db = Encoded::new(&b, None)?;
        let ready = t.elapsed().as_secs_f64();
        let q = HeQuery::new(count, j)?;
        let a = db.answer(&q.key, &q.queries)?;
        let server = median(|| Ok(db.answer(&q.key, &q.queries)?))?;
        let client = median(|| {
            HeQuery::new(count, j)?;
            anyhow::ensure!(l.open(&index, &q.recover(&a, l.row)?)?.is_some());
            Ok(())
        })?;
        let size = |v: &[Bytes]| v.iter().map(|b| b.0.len()).sum::<usize>();
        println!(
            "| {n} | {count} × {} | homomórfico | {server:.0} | {client:.0} | {:.0} | {:.0} | {:.0} | {ready:.1} |",
            l.row,
            kb(q.key.0.len() + size(&q.queries)),
            kb(size(&a)),
            db.memory() as f64 / 1e6
        );
    }
    println!("\nMediana de 15 leituras; o servidor homomórfico usa até 4 núcleos por leitura.");
    Ok(())
}

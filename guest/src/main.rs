use risc0_zkvm::guest::env;
use std::io::Read;

fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).expect("read input");
    // Aborting yields no proof. The message goes only to the local prover.
    match ordns_core::relation::run(&input) {
        Ok(public) => env::commit_slice(&public),
        Err(e) => panic!("{e}"),
    }
}

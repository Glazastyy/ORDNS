#!/usr/bin/env bash
# Rebuilds the zkVM guest and installs it as crates/ordns-zkp/elf/guest.elf.
# Needs only the upstream toolchain plus `rustup component add rust-src`.
# The guest's image ID is part of the governance manifest: replacing the ELF
# is a protocol change that every operator must agree on.
set -euo pipefail
cd "$(dirname "$0")"
sep=$'\x1f'
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$(rustc --print sysroot)"
flags=(
  -C passes=lower-atomic
  -C link-arg=-Ttext=0x00200800
  -C link-arg=--fatal-warnings
  -C panic=abort
  --cfg 'getrandom_backend="custom"'
  "--remap-path-prefix=$(cd .. && pwd)=/ordns"
  "--remap-path-prefix=$cargo_home=/cargo"
  "--remap-path-prefix=$sysroot=/rust"
)
export CARGO_ENCODED_RUSTFLAGS="$(IFS=$sep; echo "${flags[*]}")"
export RUSTC_BOOTSTRAP=1
target=riscv32im-risc0-zkvm-elf
cargo build --release --locked --target "$target" \
  -Zbuild-std=std,panic_abort -Zbuild-std-features=compiler-builtins-mem
install -D -m 644 "target/$target/release/ordns-guest" ../crates/ordns-zkp/elf/guest.elf
sha256sum ../crates/ordns-zkp/elf/guest.elf

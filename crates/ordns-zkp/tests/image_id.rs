//! The committed image ID must be that of the committed guest ELF.
//! After `guest/build.sh`, regenerate it with `UPDATE_GUEST_ID=1 cargo test`.
#[test]
fn guest_id_matches_elf() {
    let bin =
        risc0_binfmt::ProgramBinary::new(ordns_zkp::GUEST_ELF, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let id: [u8; 32] = risc0_binfmt::compute_image_id(&bin).unwrap().into();
    if std::env::var_os("UPDATE_GUEST_ID").is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/elf/guest.id"), id).unwrap();
        return;
    }
    assert_eq!(hex::encode(id), hex::encode(ordns_zkp::GUEST_ID));
}

//! ESP-IDF application descriptor (`.flash.appdesc`, 256 bytes).
//!
//! The ESP-IDF 2nd-stage bootloader and `espflash` require this header before
//! the app image is considered bootable. It is normally produced by the
//! `esp_bootloader_esp_idf::esp_app_desc!()` macro; this crate keeps a tiny
//! zero-dependency `repr(C)` definition so the firmware stays stable/no_std
//! without pulling the bootloader support crate (and its optional deps).
//! Layout matches ESP-IDF `esp_app_desc_t` (v5.x / v6.x compatible).

const DESC_MAGIC: u32 = 0xABCD_5432;

const fn cstr<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0;
    while i < b.len() && i < N - 1 {
        out[i] = b[i];
        i += 1;
    }
    out
}

#[repr(C)]
struct EspAppDesc {
    magic_word: u32,
    secure_version: u32,
    reserv1: [u32; 2],
    version: [u8; 32],
    project_name: [u8; 32],
    time: [u8; 16],
    date: [u8; 16],
    idf_ver: [u8; 32],
    app_elf_sha256: [u8; 32],
    min_efuse_blk_rev_full: u16,
    max_efuse_blk_rev_full: u16,
    mmu_page_size: u8,
    reserv3: [u8; 3],
    reserv2: [u32; 18],
}

// SAFETY: attribute-only; no unsafe block or operation. Rust requires
// `allow(unsafe_code)` for `link_section` because it overrides the linker's
// default placement. The section is `.flash.appdesc` as required by the
// ESP-IDF bootloader and espflash; the layout is verified by boot in QEMU.
#[allow(unsafe_code)]
#[link_section = ".flash.appdesc"]
#[used]
static ESP_APP_DESC: EspAppDesc = EspAppDesc {
    magic_word: DESC_MAGIC,
    secure_version: 0,
    reserv1: [0; 2],
    version: cstr::<32>("0.1.0"),
    project_name: cstr::<32>("qslims-esp32"),
    time: cstr::<16>("00:00:00"),
    date: cstr::<16>("Jan 01 2026"),
    idf_ver: cstr::<32>("esp-hal 1.2.3"),
    app_elf_sha256: [0; 32],
    min_efuse_blk_rev_full: 0,
    max_efuse_blk_rev_full: u16::MAX,
    mmu_page_size: 16, // log2(64 KiB MMU page)
    reserv3: [0; 3],
    reserv2: [0; 18],
};

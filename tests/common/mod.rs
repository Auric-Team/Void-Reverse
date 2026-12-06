#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// Build a minimal valid ELF64 AArch64 shared object in memory containing:
/// - `.text`:
///   - `target_fn` (VA 0x1000): `stp x29, x30, [sp, #-0x20]!`, `mov x29, sp`,
///     `mov w1, #0xA319`, `movk w1, #0xEA5D, lsl #16` (32-bit constant 0xEA5DA319),
///     `adrp x2, 0x2000`, `add x2, x2, #0x0` (refs "void_reverse_hello"),
///     `cmp w0, #0x10`, `b.lt +0x10` (0x102c),
///     `bl helper_fn` (0x1040), `b +0x8` (0x1030),
///     `add w0, w0, w1`,
///     `ldp x29, x30, [sp], #0x20`, `ret`
///   - `helper_fn` (VA 0x1040): `add w0, w0, #1`, `ret`
/// - `.rodata` (VA 0x2000): ASCII `"void_reverse_hello\0"` + UTF-16LE `"WideTest\0"`
/// - `.symtab` + `.strtab` + `.shstrtab` with Itanium C++ & Rust mangled symbols
pub fn build_synthetic_elf64_aarch64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());

    // 0x1000: target_fn
    emit32(&mut text, 0xA9BE7BFD); // stp x29, x30, [sp, #-0x20]!
    emit32(&mut text, 0x910003FD); // mov x29, sp
    emit32(&mut text, 0x52946321); // mov w1, #0xa319
    emit32(&mut text, 0x72BD4BA1); // movk w1, #0xea5d, lsl #16
    emit32(&mut text, 0x90000002); // adrp x2, 0x1000 -> actually page +1 = 0x2000:
    // Fix adrp encoding: pc=0x1010 -> page=0x1000, target=0x2000 -> imm=+1 page -> immlo=1 (bits 30:29), immhi=0
    let len_before = text.len();
    text.truncate(len_before - 4);
    emit32(&mut text, 0xB0000002); // adrp x2, #+0x1000 (0x2000)
    emit32(&mut text, 0x91000042); // add x2, x2, #0x0
    emit32(&mut text, 0x7100401F); // cmp w0, #0x10
    emit32(&mut text, 0x5400006B); // b.lt 0x1028 (+0x0c -> 0x101c + 0x0c = 0x1028)
    emit32(&mut text, 0x94000008); // bl 0x1040 (0x1020 + 0x20 = 0x1040)
    emit32(&mut text, 0x14000002); // b 0x102c (0x1024 + 0x08 = 0x102c)
    emit32(&mut text, 0x0B010000); // 0x1028: add w0, w0, w1
    emit32(&mut text, 0xA8C27BFD); // 0x102c: ldp x29, x30, [sp], #0x20
    emit32(&mut text, 0xD65F03C0); // 0x1030: ret
    // Pad to 0x1040 (12 bytes = 3 nops)
    emit32(&mut text, 0xD503201F); // 0x1034: nop
    emit32(&mut text, 0xD503201F); // 0x1038: nop
    emit32(&mut text, 0xD503201F); // 0x103c: nop
    // 0x1040: helper_fn
    emit32(&mut text, 0x11000400); // add w0, w0, #1
    emit32(&mut text, 0xD65F03C0); // ret
    assert_eq!(text.len(), 0x48);

    let mut rodata = Vec::<u8>::new();
    rodata.extend_from_slice(b"void_reverse_hello\0\0");
    // UTF-16LE "WideTest\0" at offset 20
    for ch in "WideTest\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }
    rodata.extend_from_slice(b"AnotherAsciiString_42\0");

    build_elf64_image(183 /* EM_AARCH64 */, 0x1000, &text, &rodata, &[
        ("_ZN4void7reverse9target_fnEi", 0x1000, 0x34),
        ("_ZN12void_reverse9helper_fn17h0123456789abcdefE", 0x1040, 0x08),
    ])
}

/// Build a minimal valid ELF64 x86_64 binary in memory containing:
/// - `.text`:
///   - `compute_x64` (VA 0x1000): prologue, RIP-relative LEA to `.rodata`,
///     loop + conditional branch, call to `leaf_x64`, epilogue, ret
///   - `leaf_x64` (VA 0x1040): `lea eax, [rdi + rsi]`, `ret`
/// - `.rodata` (VA 0x2000): `"hello_x64_sysv\0"` + UTF-16LE `"Utf16Win\0"`
pub fn build_synthetic_elf64_x86_64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    // 0x1000: push rbp; mov rbp, rsp; sub rsp, 0x10
    text.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x10]);
    // 0x1008: lea rdx, [rip + disp32] -> target 0x2000; next rip = 0x100f; disp = 0x0ff1
    text.extend_from_slice(&[0x48, 0x8D, 0x15, 0xF1, 0x0F, 0x00, 0x00]);
    // 0x100f: cmp edi, 5 (3 bytes: 83 FF 05)
    text.extend_from_slice(&[0x83, 0xFF, 0x05]);
    // 0x1012: jle +0x0a -> target 0x101e (2 bytes: 7E 0A)
    text.extend_from_slice(&[0x7E, 0x0A]);
    // 0x1014: call 0x1040 -> next rip = 0x1019; disp = 0x27 (5 bytes: E8 27 00 00 00)
    text.extend_from_slice(&[0xE8, 0x27, 0x00, 0x00, 0x00]);
    // 0x1019: jmp +0x06 -> target 0x1021 (2 bytes: EB 06)
    text.extend_from_slice(&[0xEB, 0x06]);
    // 0x101b: nop; nop; nop -> align 0x101e
    text.extend_from_slice(&[0x90, 0x90, 0x90]);
    // 0x101e: lea eax, [rdi + 0x2a] (3 bytes: 8D 47 2A)
    text.extend_from_slice(&[0x8D, 0x47, 0x2A]);
    // 0x1021: add rsp, 0x10; pop rbp; ret (6 bytes)
    text.extend_from_slice(&[0x48, 0x83, 0xC4, 0x10, 0x5D, 0xC3]);
    while text.len() < 0x40 {
        text.push(0x90);
    }
    // 0x1040: leaf_x64: lea eax, [rdi + rsi]; ret
    text.extend_from_slice(&[0x8D, 0x04, 0x37, 0xC3]);

    let mut rodata = Vec::<u8>::new();
    rodata.extend_from_slice(b"hello_x64_sysv\0\0");
    for ch in "Utf16Win\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }

    build_elf64_image(62 /* EM_X86_64 */, 0x1000, &text, &rodata, &[
        ("_ZN4core7computeEii", 0x1000, 0x27),
        ("leaf_x64", 0x1040, 0x04),
    ])
}

/// Build a minimal valid ELF32 ARM32 binary in memory (`EM_ARM = 40`).
pub fn build_synthetic_elf32_arm32() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    // 0x1000: arm32_add
    emit32(&mut text, 0xE92D4010); // push {r4, lr}
    emit32(&mut text, 0xE0800001); // add r0, r0, r1
    emit32(&mut text, 0xE2800007); // add r0, r0, #7
    emit32(&mut text, 0xE8BD8010); // pop {r4, pc}

    let rodata = b"arm32_test_string\0".to_vec();

    // Build minimal ELF32 (little-endian, ET_DYN, EM_ARM)
    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    let strtab = b"\0arm32_add\0";
    // Elf32_Sym (16 bytes each): null + arm32_add
    let mut symtab = vec![0u8; 16];
    let mut push_sym32 = |name_off: u32, val: u32, size: u32, info: u8, shndx: u16| {
        symtab.extend_from_slice(&name_off.to_le_bytes());
        symtab.extend_from_slice(&val.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
        symtab.push(info);
        symtab.push(0);
        symtab.extend_from_slice(&shndx.to_le_bytes());
    };
    push_sym32(1, 0x1000, text.len() as u32, (1 << 4) | 2 /* STB_GLOBAL | STT_FUNC */, 1);

    let text_off = 0x1000u32;
    let rodata_off = 0x2000u32;
    let symtab_off = 0x2100u32;
    let strtab_off = 0x2200u32;
    let shstrtab_off = 0x2300u32;
    let shoff = 0x2400u32;

    let mut img = vec![0u8; shoff as usize + 6 * 40];
    // ELF32 header (52 bytes)
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 1; // ELFCLASS32
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..28].copy_from_slice(&0x1000u32.to_le_bytes()); // e_entry
    img[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
    img[32..36].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
    img[36..40].copy_from_slice(&0x05000000u32.to_le_bytes()); // EF_ARM_EABI_VER5
    img[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    img[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    img[44..46].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    img[46..48].copy_from_slice(&40u16.to_le_bytes()); // e_shentsize
    img[48..50].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
    img[50..52].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx

    // 2 program headers (PT_LOAD for .text and .rodata)
    let write_ph32 = |buf: &mut [u8], idx: usize, off: u32, vaddr: u32, sz: u32, flags: u32| {
        let base = 52 + idx * 32;
        buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[base + 4..base + 8].copy_from_slice(&off.to_le_bytes());
        buf[base + 8..base + 12].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 16..base + 20].copy_from_slice(&sz.to_le_bytes());
        buf[base + 20..base + 24].copy_from_slice(&sz.to_le_bytes());
        buf[base + 24..base + 28].copy_from_slice(&flags.to_le_bytes());
        buf[base + 28..base + 32].copy_from_slice(&0x1000u32.to_le_bytes());
    };
    write_ph32(&mut img, 0, text_off, 0x1000, text.len() as u32, 5 /* PF_R|PF_X */);
    write_ph32(&mut img, 1, rodata_off, 0x2000, rodata.len() as u32, 4 /* PF_R */);

    img[text_off as usize..text_off as usize + text.len()].copy_from_slice(&text);
    img[rodata_off as usize..rodata_off as usize + rodata.len()].copy_from_slice(&rodata);
    img[symtab_off as usize..symtab_off as usize + symtab.len()].copy_from_slice(&symtab);
    img[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(strtab);
    img[shstrtab_off as usize..shstrtab_off as usize + shstrtab.len()].copy_from_slice(shstrtab);

    let write_sh32 = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      sh_type: u32,
                      flags: u32,
                      addr: u32,
                      off: u32,
                      size: u32,
                      link: u32,
                      info: u32,
                      entsize: u32| {
        let b = shoff as usize + idx * 40;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&flags.to_le_bytes());
        buf[b + 12..b + 16].copy_from_slice(&addr.to_le_bytes());
        buf[b + 16..b + 20].copy_from_slice(&off.to_le_bytes());
        buf[b + 20..b + 24].copy_from_slice(&size.to_le_bytes());
        buf[b + 24..b + 28].copy_from_slice(&link.to_le_bytes());
        buf[b + 28..b + 32].copy_from_slice(&info.to_le_bytes());
        buf[b + 32..b + 36].copy_from_slice(&4u32.to_le_bytes());
        buf[b + 36..b + 40].copy_from_slice(&entsize.to_le_bytes());
    };
    // shstrtab offsets: \0(0) .text(1) .rodata(7) .symtab(15) .strtab(23) .shstrtab(31)
    write_sh32(&mut img, 1, 1, 1, 6, 0x1000, text_off, text.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 2, 7, 1, 2, 0x2000, rodata_off, rodata.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 3, 15, 2, 0, 0, symtab_off, symtab.len() as u32, 4, 1, 16);
    write_sh32(&mut img, 4, 23, 3, 0, 0, strtab_off, strtab.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 5, 31, 3, 0, 0, shstrtab_off, shstrtab.len() as u32, 0, 0, 0);
    img
}

/// Build a minimal valid 64-bit Mach-O AArch64 binary with `__TEXT,__text`, `__TEXT,__cstring`,
/// `LC_SYMTAB`, and `LC_FUNCTION_STARTS`.
pub fn build_synthetic_macho64_arm64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    // 0x100001000: _macho_entry
    emit32(&mut text, 0xA9BF7BFD); // stp x29, x30, [sp, #-0x10]!
    emit32(&mut text, 0x910003FD); // mov x29, sp
    emit32(&mut text, 0x0B010000); // add w0, w0, w1
    emit32(&mut text, 0xA8C17BFD); // ldp x29, x30, [sp], #0x10
    emit32(&mut text, 0xD65F03C0); // ret

    let cstring = b"macho_arm64_banner\0";
    let text_off = 0x1000u32;
    let cstr_off = 0x1100u32;
    let func_starts_off = 0x1200u32;
    let symtab_off = 0x1300u32;
    let strtab_off = 0x1400u32;
    let total_size = 0x1500usize;

    let mut img = vec![0u8; total_size];
    // mach_header_64 (32 bytes)
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let write_u64 = |buf: &mut [u8], off: usize, v: u64| buf[off..off + 8].copy_from_slice(&v.to_le_bytes());

    // Load commands:
    // 1. LC_SEGMENT_64 (72 + 2*80 = 232 bytes)
    // 2. LC_SYMTAB (24 bytes)
    // 3. LC_FUNCTION_STARTS (16 bytes)
    let sizeofcmds = (232 + 24 + 16) as u32;
    write_u32(&mut img, 0, 0xFEEDFACF); // MH_MAGIC_64
    write_u32(&mut img, 4, 0x0100000C); // CPU_TYPE_ARM64
    write_u32(&mut img, 8, 0);          // CPU_SUBTYPE_ARM64_ALL
    write_u32(&mut img, 12, 2);         // MH_EXECUTE
    write_u32(&mut img, 16, 3);         // ncmds
    write_u32(&mut img, 20, sizeofcmds);
    write_u32(&mut img, 24, 0x00200085); // MH_NOUNDEFS | MH_DYLDLINK | MH_PIE
    write_u32(&mut img, 28, 0);

    // Command 1: LC_SEGMENT_64 (__TEXT) at offset 32
    let c1 = 32;
    write_u32(&mut img, c1, 0x19); // LC_SEGMENT_64
    write_u32(&mut img, c1 + 4, 232);
    img[c1 + 8..c1 + 14].copy_from_slice(b"__TEXT");
    write_u64(&mut img, c1 + 24, 0x1_0000_0000); // vmaddr
    write_u64(&mut img, c1 + 32, 0x4000);        // vmsize
    write_u64(&mut img, c1 + 40, 0);             // fileoff
    write_u64(&mut img, c1 + 48, 0x1500);        // filesize
    write_u32(&mut img, c1 + 56, 7);             // maxprot
    write_u32(&mut img, c1 + 60, 5);             // initprot (R|X)
    write_u32(&mut img, c1 + 64, 2);             // nsects
    write_u32(&mut img, c1 + 68, 0);

    // Section 1: __text (80 bytes at c1+72)
    let s1 = c1 + 72;
    img[s1..s1 + 6].copy_from_slice(b"__text");
    img[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
    write_u64(&mut img, s1 + 32, 0x1_0000_1000); // addr
    write_u64(&mut img, s1 + 40, text.len() as u64);
    write_u32(&mut img, s1 + 48, text_off);
    write_u32(&mut img, s1 + 52, 2); // align 2^2
    write_u32(&mut img, s1 + 64, 0x80000400); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

    // Section 2: __cstring (80 bytes at c1+152)
    let s2 = c1 + 152;
    img[s2..s2 + 9].copy_from_slice(b"__cstring");
    img[s2 + 16..s2 + 22].copy_from_slice(b"__TEXT");
    write_u64(&mut img, s2 + 32, 0x1_0000_1100);
    write_u64(&mut img, s2 + 40, cstring.len() as u64);
    write_u32(&mut img, s2 + 48, cstr_off);
    write_u32(&mut img, s2 + 64, 2); // S_CSTRING_LITERALS

    // Command 2: LC_SYMTAB at c1 + 232
    let c2 = c1 + 232;
    let strtab = b"\0_macho_entry\0";
    write_u32(&mut img, c2, 0x02); // LC_SYMTAB
    write_u32(&mut img, c2 + 4, 24);
    write_u32(&mut img, c2 + 8, symtab_off);
    write_u32(&mut img, c2 + 12, 1); // nsyms
    write_u32(&mut img, c2 + 16, strtab_off);
    write_u32(&mut img, c2 + 20, strtab.len() as u32);

    // Command 3: LC_FUNCTION_STARTS at c2 + 24
    let c3 = c2 + 24;
    // ULEB128 for 0x1000 = [0x80, 0x20], terminator 0x00
    let func_starts_data = [0x80u8, 0x20, 0x00];
    write_u32(&mut img, c3, 0x26); // LC_FUNCTION_STARTS
    write_u32(&mut img, c3 + 4, 16);
    write_u32(&mut img, c3 + 8, func_starts_off);
    write_u32(&mut img, c3 + 12, func_starts_data.len() as u32);

    // Payload sections
    img[text_off as usize..text_off as usize + text.len()].copy_from_slice(&text);
    img[cstr_off as usize..cstr_off as usize + cstring.len()].copy_from_slice(cstring);
    img[func_starts_off as usize..func_starts_off as usize + func_starts_data.len()]
        .copy_from_slice(&func_starts_data);

    // nlist_64 (16 bytes) at symtab_off
    let nl = symtab_off as usize;
    write_u32(&mut img, nl, 1); // n_strx -> "_macho_entry"
    img[nl + 4] = 0x0F; // N_SECT | N_EXT
    img[nl + 5] = 1;    // n_sect = 1 (__text)
    write_u64(&mut img, nl + 8, 0x1_0000_1000);

    img[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(strtab);
    img
}

/// Compile a deterministic x86_64 PE64 test binary using MinGW GCC if available.
/// Returns `Some(path)` containing known functions (`branch_fn`, `loop_sum`, `switch_dispatch`,
/// `struct_reader`) with ground-truth C semantics.
pub fn compile_synthetic_pe64_with_gcc(tag: &str) -> Option<PathBuf> {
    let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
    if !gcc.exists() {
        return None;
    }
    let tmp = std::env::temp_dir();
    let src_path = tmp.join(format!("void_reverse_fixture_{}.c", tag));
    let exe_path = tmp.join(format!("void_reverse_fixture_{}.exe", tag));

    let c_src = r#"
#include <stdint.h>
#include <stdio.h>

typedef struct {
    int32_t kind;
    int32_t flags;
    uint64_t value;
    const char *label;
} Packet;

__attribute__((noinline))
int helper_scale(int x, int y) {
    return (x * 3) + (y ^ 0x55);
}

__attribute__((noinline))
int branch_fn(int a, int b) {
    if (a > 10) {
        return helper_scale(a, b) + 7;
    } else if (a < 0) {
        return -b;
    }
    return a + b;
}

__attribute__((noinline))
int loop_sum(int n) {
    int acc = 0;
    for (int i = 0; i < n; ++i) {
        acc += i * 2 + 1;
    }
    return acc;
}

__attribute__((noinline))
int switch_dispatch(int code, int v) {
    switch (code) {
        case 0: return v + 11;
        case 1: return v * 5;
        case 2: return v ^ 0x1234;
        case 3: return v - 9;
        case 4: return helper_scale(v, 4);
        default: return -1;
    }
}

__attribute__((noinline))
uint64_t struct_reader(const Packet *pkt) {
    if (!pkt) return 0;
    if (pkt->flags & 1) {
        return pkt->value + (uint64_t)pkt->kind;
    }
    return pkt->value;
}

int main(int argc, char **argv) {
    Packet p = { 2, 1, 0x1000, "void_fixture_packet" };
    int r = branch_fn(argc, 4) + loop_sum(argc + 3) + switch_dispatch(argc & 3, 9);
    uint64_t s = struct_reader(&p);
    printf("result=%d sum=%llu label=%s\n", r, (unsigned long long)s, p.label);
    return r & 0x7f;
}
"#;
    std::fs::write(&src_path, c_src).ok()?;
    let status = std::process::Command::new(gcc)
        .args(["-O1", "-fno-omit-frame-pointer", "-o"])
        .arg(&exe_path)
        .arg(&src_path)
        .status()
        .ok()?;
    let _ = std::fs::remove_file(&src_path);
    if status.success() && exe_path.exists() {
        Some(exe_path)
    } else {
        None
    }
}

fn build_elf64_image(
    e_machine: u16,
    entry: u64,
    text: &[u8],
    rodata: &[u8],
    symbols: &[(&str, u64, u64)],
) -> Vec<u8> {
    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24]; // STN_UNDEF
    for &(name, va, size) in symbols {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        symtab.extend_from_slice(&name_off.to_le_bytes());
        symtab.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        symtab.push(0);
        symtab.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        symtab.extend_from_slice(&va.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
    }

    let text_off = 0x1000u64;
    let rodata_off = 0x2000u64;
    let symtab_off = 0x2400u64;
    let strtab_off = 0x2600u64;
    let shstrtab_off = 0x2800u64;
    let shoff = 0x2900u64;

    let mut img = vec![0u8; shoff as usize + 6 * 64];
    // ELF64 header (64 bytes)
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&e_machine.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
    img[62..64].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx

    // 2 PT_LOAD program headers (56 bytes each at offset 64)
    let write_ph64 = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
        let b = 64 + idx * 56;
        buf[b..b + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
        buf[b + 40..b + 48].copy_from_slice(&sz.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_ph64(&mut img, 0, 5 /* R|X */, text_off, 0x1000, text.len() as u64);
    write_ph64(&mut img, 1, 4 /* R */, rodata_off, 0x2000, rodata.len() as u64);

    img[text_off as usize..text_off as usize + text.len()].copy_from_slice(text);
    img[rodata_off as usize..rodata_off as usize + rodata.len()].copy_from_slice(rodata);
    img[symtab_off as usize..symtab_off as usize + symtab.len()].copy_from_slice(&symtab);
    img[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(&strtab);
    img[shstrtab_off as usize..shstrtab_off as usize + shstrtab.len()].copy_from_slice(shstrtab);

    let write_sh64 = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      sh_type: u32,
                      flags: u64,
                      addr: u64,
                      off: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      entsize: u64| {
        let b = shoff as usize + idx * 64;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
        buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
        buf[b + 44..b + 48].copy_from_slice(&info.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[b + 56..b + 64].copy_from_slice(&entsize.to_le_bytes());
    };
    write_sh64(&mut img, 1, 1, 1, 6, 0x1000, text_off, text.len() as u64, 0, 0, 0);
    write_sh64(&mut img, 2, 7, 1, 2, 0x2000, rodata_off, rodata.len() as u64, 0, 0, 0);
    write_sh64(&mut img, 3, 15, 2, 0, 0, symtab_off, symtab.len() as u64, 4, 1, 24);
    write_sh64(&mut img, 4, 23, 3, 0, 0, strtab_off, strtab.len() as u64, 0, 0, 0);
    write_sh64(&mut img, 5, 31, 3, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0, 0);
    img
}

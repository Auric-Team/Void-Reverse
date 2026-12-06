use crate::core::types::{AnalysisResult, BinaryImage, BytePatch, ProjectAnnotations};
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufWriter, Write as IoWrite};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn sibling_temp_path(target: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let base = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "void_reverse".to_string());
    target.with_file_name(format!(".{base}.{pid}.{seq}.tmp"))
}

fn commit_temp_file(tmp: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            // On Windows, `rename` fails with AlreadyExists when `target` exists.
            if target.exists() {
                let backup = sibling_temp_path(target);
                if fs::rename(target, &backup).is_ok() {
                    match fs::rename(tmp, target) {
                        Ok(()) => {
                            let _ = fs::remove_file(&backup);
                            return Ok(());
                        }
                        Err(e) => {
                            let _ = fs::rename(&backup, target);
                            return Err(e);
                        }
                    }
                }
            }
            Err(first_err)
        }
    }
}

fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let tmp = sibling_temp_path(target);
    let write_res: std::io::Result<()> = (|| {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to write temp file {}", tmp.display()));
    }
    if let Err(err) = commit_temp_file(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to commit file {}", target.display()));
    }
    Ok(())
}

fn escape_script_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\x00"),
            c if (c as u32) < 0x20 => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn load_project(path: &Path) -> Result<ProjectAnnotations> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read project file {}", path.display()))?;
    let mut proj: ProjectAnnotations = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse project JSON {}", path.display()))?;
    proj.types_db.rebuild_index();
    Ok(proj)
}

pub fn save_project(path: &Path, project: &ProjectAnnotations) -> Result<()> {
    let json = serde_json::to_string_pretty(project)
        .context("failed to serialize project annotations")?;
    atomic_write_bytes(path, json.as_bytes())
        .with_context(|| format!("failed to write project file {}", path.display()))?;
    Ok(())
}

pub fn apply_patches(image: &BinaryImage, patches: &[BytePatch]) -> Result<Vec<u8>> {
    let mut out = (*image.data).clone();
    for patch in patches {
        let off = image.va_to_offset(patch.va).with_context(|| {
            format!("patch VA 0x{:x} does not map to any file offset", patch.va)
        })?;
        let end = off
            .checked_add(patch.patched.len())
            .filter(|&e| e <= out.len())
            .with_context(|| {
                format!(
                    "patch at VA 0x{:x} (len {}) exceeds file bounds",
                    patch.va,
                    patch.patched.len()
                )
            })?;
        let slice = out.get_mut(off..end).with_context(|| {
            format!(
                "patch at VA 0x{:x} (len {}) exceeds file bounds",
                patch.va,
                patch.patched.len()
            )
        })?;
        slice.copy_from_slice(&patch.patched);
    }
    Ok(out)
}

pub fn export_patched_binary(
    image: &BinaryImage,
    patches: &[BytePatch],
    out_path: &Path,
) -> Result<usize> {
    let patched = apply_patches(image, patches)?;
    // Create a `.bak` safety copy when overwriting the live source binary on disk
    if !image.path.is_empty() && out_path.exists() {
        let src_path = Path::new(&image.path);
        let same_file = match (fs::canonicalize(src_path), fs::canonicalize(out_path)) {
            (Ok(a), Ok(b)) => a == b,
            _ => src_path == out_path,
        };
        if same_file {
            let mut bak_name = out_path.as_os_str().to_os_string();
            bak_name.push(".bak");
            let bak_path = PathBuf::from(bak_name);
            if !bak_path.exists() {
                fs::copy(out_path, &bak_path).with_context(|| {
                    format!("failed to write safety backup {}", bak_path.display())
                })?;
            }
        }
    }
    atomic_write_bytes(out_path, &patched)
        .with_context(|| format!("failed to write patched binary {}", out_path.display()))?;
    Ok(patches.len())
}

/// Exports IDA-style annotated assembly listing (single function or full binary), streamed via `BufWriter`.
pub fn export_disasm_asm(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    func_va: Option<u64>,
    out_path: &Path,
) -> Result<usize> {
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let tmp = sibling_temp_path(out_path);
    let write_res: std::io::Result<usize> = (|| {
        let file = File::create(&tmp)?;
        let mut w = BufWriter::with_capacity(256 * 1024, file);
        writeln!(
            w,
            "; Void-Reverse Disassembly Export\n; File: {} ({} / {})\n",
            analysis.image.file_name,
            analysis.image.format.display_name(),
            analysis.image.arch.display_name()
        )?;

        let targets: Vec<_> = match func_va {
            Some(va) => analysis.function_at(va).into_iter().collect(),
            None => analysis.functions.iter().collect(),
        };

        let mut written_insns = 0usize;
        let mut bytes_hex = String::with_capacity(48);
        for f in targets {
            let name = annotations
                .renames
                .get(&f.va)
                .cloned()
                .unwrap_or_else(|| f.display_name(true).to_string());
            writeln!(
                w,
                "; ================================================================="
            )?;
            writeln!(
                w,
                "; {}  VA=0x{:X}  Size={}B  CC={}",
                name,
                f.va,
                f.size,
                f.calling_convention.display_name()
            )?;
            if let Some(proto) = annotations
                .func_prototypes
                .get(&f.va)
                .or(f.prototype.as_ref())
            {
                writeln!(w, "; Prototype: {proto}")?;
            }
            if let Some(xrefs) = analysis.xrefs_to.get(&f.va) {
                for xr in xrefs.iter().take(8) {
                    writeln!(w, "; XREF: 0x{:X} [{:?}]", xr.from_va, xr.kind)?;
                }
            }
            writeln!(w, "{name}:")?;
            if let Some(insns) = analysis.disasm_by_func.get(&f.va) {
                for insn in insns {
                    if let Some(ant) = annotations.anterior_comments.get(&insn.va) {
                        writeln!(w, "    ; {ant}")?;
                    }
                    bytes_hex.clear();
                    for (bi, &b) in insn.bytes.iter().enumerate() {
                        if bi > 0 {
                            bytes_hex.push(' ');
                        }
                        let _ = std::fmt::Write::write_fmt(&mut bytes_hex, format_args!("{:02X}", b));
                    }
                    let user_cmt = annotations.comments.get(&insn.va).map(|s| s.as_str());
                    let auto_cmt = insn.comment.as_deref();
                    let cmt = user_cmt.or(auto_cmt);
                    if let Some(c) = cmt {
                        writeln!(
                            w,
                            "  {:016X}  {:<24} {:<10} {:<36} ; {}",
                            insn.va, bytes_hex, insn.mnemonic, insn.operands, c
                        )?;
                    } else {
                        writeln!(
                            w,
                            "  {:016X}  {:<24} {:<10} {}",
                            insn.va, bytes_hex, insn.mnemonic, insn.operands
                        )?;
                    }
                    written_insns += 1;
                }
            }
            writeln!(w)?;
        }
        w.flush()?;
        Ok(written_insns)
    })();

    let written_insns = match write_res {
        Ok(n) => n,
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            return Err(err)
                .with_context(|| format!("failed to write asm export {}", out_path.display()));
        }
    };
    if let Err(err) = commit_temp_file(&tmp, out_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("failed to commit asm export {}", out_path.display()));
    }
    Ok(written_insns)
}

#[derive(Serialize)]
struct ExportedSymbolRecord {
    va: String,
    name: String,
    demangled: Option<String>,
    size: u64,
    calling_convention: String,
    comment: Option<String>,
}

pub fn export_symbols_json(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
) -> Result<usize> {
    let records: Vec<ExportedSymbolRecord> = analysis
        .functions
        .iter()
        .map(|f| {
            let name = annotations
                .renames
                .get(&f.va)
                .cloned()
                .unwrap_or_else(|| f.name.clone());
            ExportedSymbolRecord {
                va: format!("0x{:x}", f.va),
                name,
                demangled: f.demangled_name.clone(),
                size: f.size,
                calling_convention: f.calling_convention.display_name().to_string(),
                comment: annotations.comments.get(&f.va).cloned(),
            }
        })
        .collect();
    let count = records.len();
    let json = serde_json::to_string_pretty(&records)?;
    atomic_write_bytes(out_path, json.as_bytes())
        .with_context(|| format!("failed to write symbols JSON {}", out_path.display()))?;
    Ok(count)
}

pub fn export_ida_idc(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
) -> Result<usize> {
    let mut out = String::from("// Generated by Void-Reverse\n#include <idc.idc>\nstatic main() {\n");
    let mut count = 0usize;
    for (&va, name) in &annotations.renames {
        let esc = escape_script_string(name);
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("  set_name(0x{:X}, \"{}\", SN_NOWARN);\n", va, esc),
        );
        count += 1;
    }
    for (&va, cmt) in &annotations.comments {
        let esc = escape_script_string(cmt);
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("  set_cmt(0x{:X}, \"{}\", 0);\n", va, esc),
        );
        count += 1;
    }
    for f in &analysis.functions {
        if !annotations.renames.contains_key(&f.va) && !f.name.starts_with("sub_") {
            let esc = escape_script_string(&f.name);
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!("  set_name(0x{:X}, \"{}\", SN_NOWARN);\n", f.va, esc),
            );
            count += 1;
        }
    }
    out.push_str("}\n");
    atomic_write_bytes(out_path, out.as_bytes())
        .with_context(|| format!("failed to write IDC script {}", out_path.display()))?;
    Ok(count)
}

pub fn export_ghidra_python(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
) -> Result<usize> {
    let mut out = String::from(
        "# Generated by Void-Reverse (Ghidra Python)\nfrom ghidra.program.model.symbol import SourceType\n\n",
    );
    let mut count = 0usize;
    for (&va, name) in &annotations.renames {
        let esc = escape_script_string(name);
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "createLabel(toAddr(0x{:X}), \"{}\", True, SourceType.USER_DEFINED)\n",
                va, esc
            ),
        );
        count += 1;
    }
    for (&va, cmt) in &annotations.comments {
        let esc = escape_script_string(cmt);
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("setEOLComment(toAddr(0x{:X}), \"{}\")\n", va, esc),
        );
        count += 1;
    }
    for (&va, proto) in &annotations.func_prototypes {
        let esc = escape_script_string(proto);
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("setPlateComment(toAddr(0x{:X}), \"{}\")\n", va, esc),
        );
        count += 1;
    }
    for f in &analysis.functions {
        if !annotations.renames.contains_key(&f.va) && !f.name.starts_with("sub_") {
            let esc = escape_script_string(&f.name);
            let source_type = if f.is_import_stub {
                "SourceType.IMPORTED"
            } else {
                "SourceType.ANALYSIS"
            };
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "createLabel(toAddr(0x{:X}), \"{}\", False, {})\n",
                    f.va, esc, source_type
                ),
            );
            count += 1;
        }
    }
    atomic_write_bytes(out_path, out.as_bytes())
        .with_context(|| format!("failed to write Ghidra Python script {}", out_path.display()))?;
    Ok(count)
}

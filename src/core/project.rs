use crate::core::types::{AnalysisResult, BinaryImage, BytePatch, ProjectAnnotations};
use anyhow::{Context, Result};
use serde::Serialize;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::Path;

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
    fs::write(path, json)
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
    fs::write(out_path, &patched)
        .with_context(|| format!("failed to write patched binary {}", out_path.display()))?;
    Ok(patches.len())
}

/// Exports IDA-style annotated assembly listing (single function or full binary).
pub fn export_disasm_asm(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    func_va: Option<u64>,
    out_path: &Path,
) -> Result<usize> {
    let mut buf = String::with_capacity(64 * 1024);
    let _ = writeln!(
        buf,
        "; Void-Reverse Disassembly Export\n; File: {} ({} / {})\n",
        analysis.image.file_name,
        analysis.image.format.display_name(),
        analysis.image.arch.display_name()
    );

    let targets: Vec<_> = match func_va {
        Some(va) => analysis
            .function_at(va)
            .into_iter()
            .collect(),
        None => analysis.functions.iter().collect(),
    };

    let mut written_insns = 0usize;
    for f in targets {
        let name = annotations
            .renames
            .get(&f.va)
            .cloned()
            .unwrap_or_else(|| f.display_name(true).to_string());
        let _ = writeln!(
            buf,
            "; ================================================================="
        );
        let _ = writeln!(
            buf,
            "; {}  VA=0x{:X}  Size={}B  CC={}",
            name,
            f.va,
            f.size,
            f.calling_convention.display_name()
        );
        if let Some(proto) = annotations
            .func_prototypes
            .get(&f.va)
            .or(f.prototype.as_ref())
        {
            let _ = writeln!(buf, "; Prototype: {proto}");
        }
        if let Some(xrefs) = analysis.xrefs_to.get(&f.va) {
            for xr in xrefs.iter().take(8) {
                let _ = writeln!(buf, "; XREF: 0x{:X} [{:?}]", xr.from_va, xr.kind);
            }
        }
        let _ = writeln!(buf, "{name}:");
        if let Some(insns) = analysis.disasm_by_func.get(&f.va) {
            for insn in insns {
                if let Some(ant) = annotations.anterior_comments.get(&insn.va) {
                    let _ = writeln!(buf, "    ; {ant}");
                }
                let bytes_hex: String = insn
                    .bytes
                    .iter()
                    .map(|b| format!("{:02X}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                let user_cmt = annotations.comments.get(&insn.va).map(|s| s.as_str());
                let auto_cmt = insn.comment.as_deref();
                let cmt = user_cmt.or(auto_cmt);
                if let Some(c) = cmt {
                    let _ = writeln!(
                        buf,
                        "  {:016X}  {:<24} {:<10} {:<36} ; {}",
                        insn.va, bytes_hex, insn.mnemonic, insn.operands, c
                    );
                } else {
                    let _ = writeln!(
                        buf,
                        "  {:016X}  {:<24} {:<10} {}",
                        insn.va, bytes_hex, insn.mnemonic, insn.operands
                    );
                }
                written_insns += 1;
            }
        }
        let _ = writeln!(buf);
    }

    fs::write(out_path, buf)
        .with_context(|| format!("failed to write asm export {}", out_path.display()))?;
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
    fs::write(out_path, json)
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
        let esc = name.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(out, "  set_name(0x{:X}, \"{}\", SN_NOWARN);", va, esc);
        count += 1;
    }
    for (&va, cmt) in &annotations.comments {
        let esc = cmt.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let _ = writeln!(out, "  set_cmt(0x{:X}, \"{}\", 0);", va, esc);
        count += 1;
    }
    for f in &analysis.functions {
        if !annotations.renames.contains_key(&f.va) && !f.name.starts_with("sub_") {
            let esc = f.name.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(out, "  set_name(0x{:X}, \"{}\", SN_NOWARN);", f.va, esc);
            count += 1;
        }
    }
    out.push_str("}\n");
    fs::write(out_path, out)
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
        let esc = name.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(
            out,
            "createLabel(toAddr(0x{:X}), \"{}\", True, SourceType.USER_DEFINED)",
            va, esc
        );
        count += 1;
    }
    for (&va, cmt) in &annotations.comments {
        let esc = cmt.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let _ = writeln!(out, "setEOLComment(toAddr(0x{:X}), \"{}\")", va, esc);
        count += 1;
    }
    for (&va, proto) in &annotations.func_prototypes {
        let esc = proto.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(out, "setPlateComment(toAddr(0x{:X}), \"{}\")", va, esc);
        count += 1;
    }
    for f in &analysis.functions {
        if !annotations.renames.contains_key(&f.va) && !f.name.starts_with("sub_") {
            let esc = f.name.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(
                out,
                "createLabel(toAddr(0x{:X}), \"{}\", False, SourceType.IMPORTED)",
                f.va, esc
            );
            count += 1;
        }
    }
    fs::write(out_path, out)
        .with_context(|| format!("failed to write Ghidra Python script {}", out_path.display()))?;
    Ok(count)
}

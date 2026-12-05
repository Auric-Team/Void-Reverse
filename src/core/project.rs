use crate::core::types::{BinaryImage, BytePatch, ProjectAnnotations};
use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

pub fn load_project(path: &Path) -> Result<ProjectAnnotations> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read project file {}", path.display()))?;
    let proj: ProjectAnnotations = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse project JSON {}", path.display()))?;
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

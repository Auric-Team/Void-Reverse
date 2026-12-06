use std::path::PathBuf;

use anyhow::{Result, bail};
use void_reverse_installer::bundle::{format_bytes, pack_bundle, short_sha256};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut out_path: Option<PathBuf> = None;
    let mut items: Vec<(String, PathBuf)> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => {
                out_path = args.next().map(PathBuf::from);
            }
            "--file" => {
                let Some(spec) = args.next() else {
                    bail!("--file requires rel_path=source_path");
                };
                let Some((rel, src)) = spec.split_once('=') else {
                    bail!("--file argument must be rel_path=source_path, got: {spec}");
                };
                items.push((rel.to_string(), PathBuf::from(src)));
            }
            other => bail!("unknown argument: {other}"),
        }
    }

    let Some(out) = out_path else {
        bail!("usage: pack-payload --out <bundle.vpkg> --file rel=src ...");
    };
    if items.is_empty() {
        bail!("at least one --file rel=src entry is required");
    }

    let pairs: Vec<(&str, &std::path::Path)> = items
        .iter()
        .map(|(r, p)| (r.as_str(), p.as_path()))
        .collect();
    let manifest = pack_bundle(&pairs, &out)?;
    let pkg_size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    println!(
        "Packed {} files: {} raw -> {} compressed ({:.1}%) -> {}",
        manifest.files.len(),
        format_bytes(manifest.total_uncompressed),
        format_bytes(pkg_size),
        (pkg_size as f64 / manifest.total_uncompressed.max(1) as f64) * 100.0,
        out.display()
    );
    for f in &manifest.files {
        println!(
            "  - {:<20} {:>9} -> {:>9}  sha256={}",
            f.rel_path,
            format_bytes(f.uncompressed_size),
            format_bytes(f.compressed_size),
            short_sha256(&f.sha256, 16)
        );
    }
    Ok(())
}

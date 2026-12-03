use std::collections::HashSet;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[macro_use]
extern crate anyhow;
use clap::Parser;
use env_logger::Env;
use log::{debug, info, trace};

mod constants;
mod dencrypt;
mod extract;

use crate::constants::*;

/// Extract PAK files from AquaNox (2001) and AquaNox 2: Revelation (2003).
///
/// The PAK files can be found in the game installation directories at:
///
///   - AquaNox:   AquaNox/dat/pak
///   - AquaNox 2: AquaNox 2 Revelation/pak
#[derive(Parser)]
#[command(version, verbatim_doc_comment)]
struct Cli {
    /// PAK files to extract, or directories to search recursively for PAK files.
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Directory where the extracted files are written.
    #[arg(long, default_value = OUT_DIR)]
    out_dir: PathBuf,
}

fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    env_logger::init_from_env(Env::default().default_filter_or("info"));

    debug_assert_eq!(KEY_2.len() as u32, KEY_LENGTH);
    debug_assert_eq!(KEY_3.len() as u32, KEY_LENGTH);

    info!("Starting...");
    let start_time = Instant::now();

    let mut pak_paths = Vec::new();
    for path in &cli.paths {
        collect_pak_files(path, &mut pak_paths)?;
    }

    for pak_path in dedup_pak_files(pak_paths)? {
        extract::extract_pak(pak_path, &cli.out_dir)?;
    }

    let elapsed = Instant::now() - start_time;
    info!("Time elapsed: {:.4} seconds", elapsed.as_secs_f64());
    info!("Done.");

    Ok(())
}

/// Collect the PAK files that the given input path points to.
///
/// A file path is collected as is, regardless of its extension.
/// A directory path is walked for files with the PAK extension.
fn collect_pak_files(path: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    if path.is_file() {
        info!("Found {}", path.display());
        out.push(path.to_owned());
        Ok(())
    } else if path.is_dir() {
        walk_pak_files(path, out)
    } else {
        Err(anyhow!("Path is not a file or directory: {}", path.display()))
    }
}

/// Remove PAK paths that point to a file that was already collected.
///
/// Paths are compared in canonical form, so different spellings of the
/// same file are detected. The order of first occurrence is kept.
fn dedup_pak_files(paths: Vec<PathBuf>) -> anyhow::Result<Vec<PathBuf>> {
    let mut seen = HashSet::new();
    let mut unique = Vec::with_capacity(paths.len());

    for path in paths {
        if seen.insert(path.canonicalize()?) {
            unique.push(path);
        } else {
            debug!("Skipping duplicate {}", path.display());
        }
    }

    Ok(unique)
}

/// Walk the given directory's children, and collect every
/// filesystem path that matches the expected PAK file extension.
fn walk_pak_files<P: AsRef<Path>>(path: P, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    let path = path.as_ref();
    let walker = walkdir::WalkDir::new(path);

    for entry in walker {
        let dir_entry = entry?;
        let path = dir_entry.path();
        let file_name = dir_entry.file_name().to_str().unwrap();
        if file_name.ends_with(PAK_EXT) && path.is_file() {
            info!("Found {}", path.display());
            out.push(path.to_owned());
        } else {
            trace!("Found {}", path.display());
        }
    }

    Ok(())
}

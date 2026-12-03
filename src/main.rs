use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[macro_use]
extern crate anyhow;
use clap::Parser;
use env_logger::Env;
use log::{info, trace};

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
    /// Directories to search recursively for PAK files.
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
        walk_pak_files(path, &mut pak_paths)?;
    }

    for pak_path in pak_paths {
        extract::extract_pak(pak_path, &cli.out_dir)?;
    }

    let elapsed = Instant::now() - start_time;
    info!("Time elapsed: {:.4} seconds", elapsed.as_secs_f64());
    info!("Done.");

    Ok(())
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

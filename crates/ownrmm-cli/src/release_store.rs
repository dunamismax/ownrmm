//! `ownrmm-cli release add`: puts a signed release of the agent into the server's release store (`PR-210`).
//!
//! It runs on the server's host, for whoever administers it, and holds no key: what it takes was signed on a machine that is
//! offline ([`crate::signing`]). It asks no database and no network.

use std::path::PathBuf;
use std::process::ExitCode;

use ownrmm_db::releases::{AddedRelease, ReleaseStore};
use ownrmm_proto::manifest::{ReleaseManifest, trusted_release_keys};

fn shown(manifest: &ReleaseManifest) -> String {
    format!("{} for {}, SHA-256 {}", manifest.version, manifest.target_triple, manifest.sha256)
}

/// `ownrmm-cli release add <store> <agent program>`. Exits 0 if the store has the release, and 1 if it was not added.
pub(crate) fn add(store: &str, program: &str) -> ExitCode {
    let trusted = trusted_release_keys();
    if trusted.is_empty() {
        eprintln!("ownrmm-cli: this build holds no release key, so nothing is a release to it. Nothing was added.");
        return ExitCode::FAILURE;
    }
    match ReleaseStore::new(PathBuf::from(store)).add(program.as_ref(), &trusted) {
        Ok(AddedRelease::Added(manifest)) => {
            println!("Added {}.", shown(&manifest));
            println!("The server finds it within about a minute. No PC is offered it by that alone.");
            ExitCode::SUCCESS
        }
        Ok(AddedRelease::AlreadyThere(manifest)) => {
            println!("The store has {} already.", shown(&manifest));
            ExitCode::SUCCESS
        }
        Err(problem) => {
            eprintln!("ownrmm-cli: {program} was not added: {problem}.");
            ExitCode::FAILURE
        }
    }
}

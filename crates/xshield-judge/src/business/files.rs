//! Scripts, styles, fonts and pictures that a page of this session names. A
//! request for exactly such a file reads no business object by itself.
use std::collections::HashMap;

use crate::context::Digest16;

/// Bounds the files remembered by one session.
const FILES: usize = 1024;

#[derive(Debug, Clone, Copy)]
struct Seen {
    source: u128,
    until: u64,
    // It was loaded, so whatever it names may follow.
    loaded: bool,
}

/// The address of a file, and how this login could have written it itself.
pub(crate) struct FileAddress {
    pub file: Digest16,
    pub marks: Vec<Digest16>,
}

#[derive(Debug, Default)]
pub(crate) struct Files(HashMap<Digest16, Seen>);

impl Files {
    /// The response that named this file.
    pub(crate) fn named(&self, file: Digest16, now: u64) -> Option<u128> {
        let seen = self.0.get(&file).filter(|seen| now < seen.until)?;
        Some(seen.source)
    }

    /// The scripts and styles that were loaded, and what named them.
    pub(crate) fn loaded(&self, now: u64) -> impl Iterator<Item = (Digest16, u128)> {
        self.0
            .iter()
            .filter(move |(_, seen)| seen.loaded && now < seen.until)
            .map(|(file, seen)| (*file, seen.source))
    }

    pub(crate) fn load(&mut self, file: Digest16) {
        if let Some(seen) = self.0.get_mut(&file) {
            seen.loaded = true;
        }
    }

    pub(crate) fn insert(&mut self, file: Digest16, source: u128, now: u64, until: u64) {
        if self.0.len() >= FILES && !self.0.contains_key(&file) {
            self.0.retain(|_, seen| now < seen.until);
            // A loaded script still names files that the page needs later.
            let oldest = self
                .0
                .iter()
                .min_by_key(|(_, seen)| (seen.loaded, seen.source));
            if self.0.len() >= FILES
                && let Some(file) = oldest.map(|(file, _)| *file)
            {
                self.0.remove(&file);
            }
        }
        let loaded = self.0.get(&file).is_some_and(|seen| seen.loaded);
        self.0.insert(
            file,
            Seen {
                source,
                until,
                loaded,
            },
        );
    }
}

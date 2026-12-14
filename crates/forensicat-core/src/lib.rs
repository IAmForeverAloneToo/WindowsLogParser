//! The Forensicat collection format, shared by the collector (`pounce`) and
//! the parser (`wlp`, to be renamed `forensicat`).
//!
//! A collection is one file, `<name>.tar.zst` (or `.tar.xz`), with
//! `<name>.manifest.json` beside it. The file is a tar archive written as a
//! sequence of stand-alone compressed segments; the manifest lists every
//! segment and every file with its SHA-256. See docs/collection-format.md.

pub mod manifest;
pub mod status;
pub mod tar;
pub mod targets;
pub mod verify;
pub mod writer;

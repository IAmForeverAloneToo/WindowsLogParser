//! Windows Log Parser (WLP): builds one forensic timeline, structured errors and
//! a coverage report from a directory of already-collected Windows artifacts.
//! It reads copies only; see `guard` for the locations it refuses.

pub mod artifacts;
pub mod browser;
pub mod collection_input;
pub mod collector;
pub mod discover;
pub mod etl;
pub mod evtx_source;
pub mod export;
pub mod guard;
pub mod image;
pub mod localtime;
pub mod mft_source;
pub mod model;
pub mod output;
pub mod pivots;
pub mod pst;
pub mod registry;
pub mod render;
pub mod report;
pub mod run;
pub mod sigma;
pub mod sorter;
pub mod srum;
pub mod timefmt;
pub mod usn_source;
pub mod webcache;
pub mod zip_input;

// SPDX-License-Identifier: AGPL-3.0-only
//! Server software for Minecraft, fetched from the people who publish it: the
//! vanilla server jar from Mojang and Paper from PaperMC. The panel asks for the
//! list of versions, picks one and installs it into a server's folder.
//!
//! Safety rests on three things: only fixed hosts are contacted, over HTTPS
//! (see [`Fetcher`]); every file is checked against the checksum its publisher
//! gives before it is used; and the file is put in place all-or-nothing, with
//! the one it replaces kept as `<name>.previous`.

mod bedrock;
mod catalog;
mod fetch;
mod paper;
mod vanilla;

pub use catalog::{Catalog, Installed, Kind, Resolved, Software, Version, MAX_JAR};
pub use fetch::{Downloaded, Expect, Fetcher, Sum};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An address that may not be contacted.
    #[error("refused: {0}")]
    Url(String),
    #[error("could not reach the download site: {0}")]
    Network(String),
    #[error("the download site answered with an error ({0})")]
    Status(u16),
    #[error("the download is larger than it should be")]
    TooBig,
    #[error("the downloaded file does not match its checksum")]
    Checksum,
    /// A reply that is not what was expected, or a version that does not exist.
    #[error("{0}")]
    Data(String),
    #[error("{0}")]
    Io(String),
}

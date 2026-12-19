//! Every integration test, one module per file of this directory, in one binary.

#[path = "../common/mod.rs"]
mod common;

automod::dir!("tests/integration");

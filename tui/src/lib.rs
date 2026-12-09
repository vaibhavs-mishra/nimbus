// SPDX-License-Identifier: Apache-2.0
//! Nimbus terminal UI: renders the JSON that the `nimbus` CLI prints.
//!
//! The Python engine is the only decision-maker. This crate starts the CLI as a subprocess (argv only, scrubbed
//! environment, no shell), treats every byte of its output as untrusted text and never applies anything.

pub mod app;
pub mod artifacts;
pub mod clipboard;
pub mod demo;
pub mod mascot;
pub mod model;
pub mod patch;
pub mod pathcheck;
pub mod recipes;
pub mod runner;
pub mod sanitize;
pub mod theme;
pub mod ui;

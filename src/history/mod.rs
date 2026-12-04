//! Read and change the history of local decisions.

pub(crate) mod act;
pub mod log;
pub mod past;
mod why;

#[cfg(test)]
pub(crate) mod tests;

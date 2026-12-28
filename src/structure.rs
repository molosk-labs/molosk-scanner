//! Checks that need the shape of the code: functions, blocks, loops and branches.

use crate::analyze::{Ctx, Hit};

/// Something a file imports, as written in the code.
#[derive(Debug, Clone, Default)]
pub struct Import {
    /// Line, starting at 1.
    pub line: u32,
    pub target: String,
}

/// A function or method found in a file.
#[derive(Debug, Clone, Default)]
pub struct Func {
    pub name: String,
    /// Index of the line with the header.
    pub start: usize,
    /// Index of the first line of the body.
    pub body: usize,
    /// Index of the last line.
    pub end: usize,
    pub params: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub hits: Vec<Hit>,
    /// Functions found; `None` when the language has no function syntax the scanner knows.
    pub functions: Option<u64>,
    pub imports: Vec<Import>,
    pub funcs: Vec<Func>,
}

pub fn analyze(_ctx: &Ctx) -> Outcome {
    Outcome::default()
}

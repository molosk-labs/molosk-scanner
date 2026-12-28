//! Follows request data inside a function, from where it enters to where it is used.

use crate::analyze::{Ctx, Hit};
use crate::structure::Func;

pub fn analyze(_ctx: &Ctx, _funcs: &[Func]) -> Vec<Hit> {
    Vec::new()
}

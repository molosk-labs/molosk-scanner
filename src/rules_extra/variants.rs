//! More expressions for the rules of the platform catalog: the same rule in the
//! languages added later.

use super::Variant;

pub const VARIANTS: &[Variant] = &[];

/// (rule, languages): the expression of the platform rule is not tried on these
/// languages. For a rule that lists every first language and so reaches the ones added
/// later, where its expression means something else.
pub const NOT_IN: &[(&str, &[&str])] = &[];

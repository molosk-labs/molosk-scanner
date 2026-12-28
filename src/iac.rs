//! Checks for infrastructure files: Dockerfile, Compose, Kubernetes, Terraform,
//! CloudFormation and CI pipelines.

use crate::analyze::{Ctx, Hit};

pub fn analyze(_ctx: &Ctx) -> Vec<Hit> {
    Vec::new()
}

//! cfss-core: platform-independent logic for CFSS (policy schema, box identity,
//! session layout, reports). Everything here is testable on any OS; all Win32
//! enforcement lives in `cfss-runner`.

pub mod boxes;
pub mod policy;
pub mod report;

pub use boxes::{BoxId, BoxLayout};
pub use policy::{Policy, PolicyError};
pub use report::SessionReport;

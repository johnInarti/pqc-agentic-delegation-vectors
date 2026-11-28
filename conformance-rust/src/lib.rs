//! Independent reference verifier for draft-durga-pquip-pqc-agentic-delegation-02,
//! following the step-by-step procedure of CONFORMANCE.md §2.

pub mod b64;
pub mod hex;
pub mod jcs;
pub mod json;
pub mod scope;
pub mod verify;

pub use verify::{verify, Input, Verdict};

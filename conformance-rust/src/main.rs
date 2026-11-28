//! pq-agentic-verify: reads one CONFORMANCE.md §1.1 `input` object on stdin,
//! prints `{"verdict":"<VERDICT>","code":<int>}` on stdout and a one-line
//! reason on stderr. Exit 0 whenever a verdict was produced; 2 when stdin is
//! unusable.

use pq_agentic_conformance::{json, verify, Input};
use std::io::Read;
use std::process::ExitCode;

fn unusable(why: &str) -> ExitCode {
    eprintln!("unusable input: {}", why);
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut raw = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw) {
        return unusable(&format!("cannot read stdin: {}", e));
    }
    let text = match String::from_utf8(raw) {
        Ok(t) => t,
        Err(_) => return unusable("stdin is not UTF-8"),
    };
    let top = match json::parse(&text) {
        Ok(v) => v,
        Err(e) => return unusable(&format!("stdin is not strict JSON: {}", e)),
    };
    let input = match Input::from_value(&top) {
        Ok(i) => i,
        Err(e) => return unusable(&e),
    };
    let (verdict, reason) = verify(&input);
    println!("{{\"verdict\":\"{}\",\"code\":{}}}", verdict.name(), verdict.code());
    eprintln!("{}: {}", verdict.name(), reason.replace('\n', " "));
    ExitCode::SUCCESS
}

//! Prints the TypeScript declarations of the operator API's types. Run it from the repository root:
//!
//! ```sh
//! cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts
//! ```
//!
//! It writes to standard output and touches no file itself.

fn main() {
    print!("{}", ownrmm_proto::api::typescript());
}

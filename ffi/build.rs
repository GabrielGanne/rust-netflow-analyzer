// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sets the shared library SONAME to `libnetflow_analyzer.so.<ABI>`, taking
//! the ABI version from `NETFLOW_ANALYZER_ABI_VERSION` so the two cannot drift.

use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=src/lib.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let source = fs::read_to_string("src/lib.rs").expect("read src/lib.rs");
    let abi_version = source
        .lines()
        .find_map(|line| {
            line.strip_prefix("pub const NETFLOW_ANALYZER_ABI_VERSION: u32 = ")?
                .strip_suffix(';')
        })
        .expect("NETFLOW_ANALYZER_ABI_VERSION definition in src/lib.rs");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libnetflow_analyzer.so.{abi_version}");
}

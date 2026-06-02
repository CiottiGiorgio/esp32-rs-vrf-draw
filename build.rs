fn main() {
    // Compile and gzip the WASM verifier binary if changes occur
    println!("cargo:rerun-if-changed=schnorrkel-verifier-wasm/src/lib.rs");
    println!("cargo:rerun-if-changed=schnorrkel-verifier-wasm/Cargo.toml");
    println!("cargo:rerun-if-changed=src/bin/index.html");

    let status = std::process::Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            "schnorrkel-verifier-wasm/Cargo.toml",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
        ])
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .status()
        .expect("failed to run cargo build for wasm");

    if !status.success() {
        panic!("failed to build wasm verifier");
    }

    let gzip_status = std::process::Command::new("gzip")
        .args([
            "-fk9",
            "schnorrkel-verifier-wasm/target/wasm32-unknown-unknown/release/schnorrkel_verifier_wasm.wasm",
        ])
        .status()
        .expect("failed to run gzip for wasm verifier");

    if !gzip_status.success() {
        panic!("failed to gzip wasm verifier");
    }

    // Gzip the HTML file if changes occur
    let gzip_html_status = std::process::Command::new("gzip")
        .args([
            "-fk9",
            "src/bin/index.html",
        ])
        .status()
        .expect("failed to run gzip for index.html");

    if !gzip_html_status.success() {
        panic!("failed to gzip index.html");
    }

    linker_be_nice();
    println!("cargo:rustc-link-arg=-Tdefmt.x");
    // make sure linkall.x is the last linker script (otherwise might cause problems with flip-link)
    println!("cargo:rustc-link-arg=-Tlinkall.x");
}

fn linker_be_nice() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        let kind = &args[1];
        let what = &args[2];

        match kind.as_str() {
            "undefined-symbol" => match what.as_str() {
                what if what.starts_with("_defmt_") => {
                    eprintln!();
                    eprintln!(
                        "💡 `defmt` not found - make sure `defmt.x` is added as a linker script and you have included `use defmt_rtt as _;`"
                    );
                    eprintln!();
                }
                "_stack_start" => {
                    eprintln!();
                    eprintln!("💡 Is the linker script `linkall.x` missing?");
                    eprintln!();
                }
                what if what.starts_with("esp_rtos_") => {
                    eprintln!();
                    eprintln!(
                        "💡 `esp-radio` has no scheduler enabled. Make sure you have initialized `esp-rtos` or provided an external scheduler."
                    );
                    eprintln!();
                }
                "embedded_test_linker_file_not_added_to_rustflags" => {
                    eprintln!();
                    eprintln!(
                        "💡 `embedded-test` not found - make sure `embedded-test.x` is added as a linker script for tests"
                    );
                    eprintln!();
                }
                "free"
                | "malloc"
                | "calloc"
                | "get_free_internal_heap_size"
                | "malloc_internal"
                | "realloc_internal"
                | "calloc_internal"
                | "free_internal" => {
                    eprintln!();
                    eprintln!(
                        "💡 Did you forget the `esp-alloc` dependency or didn't enable the `compat` feature on it?"
                    );
                    eprintln!();
                }
                _ => (),
            },
            // we don't have anything helpful for "missing-lib" yet
            _ => {
                std::process::exit(1);
            }
        }

        std::process::exit(0);
    }

    println!(
        "cargo:rustc-link-arg=-Wl,--error-handling-script={}",
        std::env::current_exe().unwrap().display()
    );
}

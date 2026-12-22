use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=c/multiverse_tc.c");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj_path = out_dir.join("multiverse_tc.o");

    let status = Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-target",
            "bpf",
            "-D__TARGET_ARCH_x86",
            "-I/usr/include/x86_64-linux-gnu",
            "-Wall",
            "-Werror",
            "-c",
            "c/multiverse_tc.c",
            "-o",
        ])
        .arg(&obj_path)
        .status()
        .expect("failed to invoke clang for eBPF compilation");

    assert!(status.success(), "clang eBPF compilation failed");
}

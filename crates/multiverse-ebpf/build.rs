use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=c/multiverse_tc.c");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj_path = out_dir.join("multiverse_tc.o");

    let mut cmd = Command::new("clang");
    cmd.args(["-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86"]);
    if Path::new("/usr/include/x86_64-linux-gnu").is_dir() {
        cmd.arg("-I/usr/include/x86_64-linux-gnu");
    }
    let status = cmd
        .args(["-Wall", "-Werror", "-c", "c/multiverse_tc.c", "-o"])
        .arg(&obj_path)
        .status()
        .expect("failed to invoke clang for eBPF compilation");

    assert!(status.success(), "clang eBPF compilation failed");
}

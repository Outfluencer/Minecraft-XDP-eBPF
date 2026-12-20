use std::path::Path;
use std::process::Command;

/// Compiles the eBPF program to `xdp/minecraft_filter.o`, which `loader/ebpf.rs`
/// embeds into the loader binary at compile time, and hands the loader the git
/// commit it is built from, which it reports in place of a version number.
fn main() {
    // explicit file list on purpose: watching the whole xdp/ directory would
    // also watch the generated .o and recompile on every build
    for source in [
        "xdp/minecraft_filter.c",
        "xdp/common.h",
        "xdp/config.h",
        "xdp/protocol.h",
        "xdp/stats.h",
        "xdp/varint.h",
    ] {
        println!("cargo:rerun-if-changed={source}");
    }
    // HEAD's reflog changes with every commit, checkout or pull, which is
    // exactly when the commit has to be read again
    let reflog = git(&["rev-parse", "--git-path", "logs/HEAD"]);
    if let Some(reflog) = reflog.filter(|path| Path::new(path).exists()) {
        println!("cargo:rerun-if-changed={reflog}");
    }

    let output = Command::new("clang")
        .args([
            "-Wall",
            "-Wextra",
            "-Wno-language-extension-token",
            "-O2",
            "-g",
            "-target",
            "bpf",
            "-mcpu=v3",
            "-c",
            "minecraft_filter.c",
            "-o",
            "minecraft_filter.o",
        ])
        .current_dir("xdp")
        .output()
        .expect("failed to run clang, is LLVM/clang installed?");

    if !output.status.success() {
        panic!(
            "clang compilation failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // same command release.yml names the release with, so both always agree
    let commit = git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=XDP_LOADER_COMMIT={commit}");
}

/// Runs git in the source directory and returns its trimmed output.
/// `None` if git is missing or the sources are not a git checkout.
fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

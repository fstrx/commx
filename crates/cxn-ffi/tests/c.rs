//! The library from where it's meant to be used: a C program, a C++ compiler and
//! Python. `CXN_SANITIZE=address` runs the C program under AddressSanitizer.

use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn here() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The library as a program would get it. Cargo is asked where it is: that
/// changes between versions.
fn library() -> PathBuf {
    static AT: OnceLock<PathBuf> = OnceLock::new();
    AT.get_or_init(|| {
        let mut c = Command::new(std::env::var_os("CARGO").unwrap_or(env!("CARGO").into()));
        c.args(["build", "--locked", "--lib", "--message-format=json"]).current_dir(here());
        if !cfg!(debug_assertions) {
            c.arg("--release");
        }
        let name = format!("{}cxn_ffi{}", DLL_PREFIX, DLL_SUFFIX);
        done(&mut c)
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter_map(|m| m["filenames"].as_array().cloned())
            .flatten()
            .map(|f| PathBuf::from(f.as_str().unwrap()))
            .find(|f| f.file_name().is_some_and(|n| *n == *name))
            .unwrap_or_else(|| panic!("no {name}"))
    })
    .clone()
}

fn compiler(cpp: bool) -> cc::Tool {
    let target = env!("TARGET");
    cc::Build::new()
        .cargo_metadata(false)
        .cpp(cpp)
        .target(target)
        .host(target)
        .opt_level(1)
        .debug(true)
        .out_dir(env!("CARGO_TARGET_TMPDIR"))
        .get_compiler()
}

/// Compile a program that uses the library, and run it.
fn run(source: &str, args: &[&str]) -> String {
    let cc = compiler(false);
    let name = Path::new(source).file_stem().unwrap().to_str().unwrap();
    let exe = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let lib = library();
    let dir = lib.parent().unwrap();
    let mut c = cc.to_command();
    c.current_dir(env!("CARGO_TARGET_TMPDIR"));
    if cc.is_like_msvc() {
        c.arg("/W3").arg("/D_CRT_SECURE_NO_WARNINGS").arg("/I").arg(here().join("include"));
        c.arg(here().join(source)).arg(format!("/Fe{}", exe.display()));
        c.arg(dir.join("cxn_ffi.dll.lib")).arg("ws2_32.lib");
    } else {
        c.args(["-std=gnu99", "-Wall", "-Wextra", "-Werror", "-pthread"]);
        if let Ok(s) = std::env::var("CXN_SANITIZE") {
            c.arg(format!("-fsanitize={s}")).arg("-fno-omit-frame-pointer");
        }
        c.arg("-I").arg(here().join("include")).arg(here().join(source)).arg("-o").arg(&exe);
        c.arg(&lib).arg(format!("-Wl,-rpath,{}", dir.display()));
    }
    done(&mut c);
    let mut c = Command::new(&exe);
    c.args(args);
    if cfg!(windows) {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let all = std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&path));
        c.env("PATH", std::env::join_paths(all).unwrap());
    }
    done(&mut c)
}

fn done(c: &mut Command) -> String {
    let out = c.output().unwrap_or_else(|e| panic!("{:?}: {e}", c.get_program()));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    // Not `{c:?}`: that has the whole environment in it, and CI logs are public.
    let what: Vec<_> = std::iter::once(c.get_program()).chain(c.get_args()).collect();
    assert!(out.status.success(), "{what:?}: {}\n{text}\n{err}", out.status);
    text
}

#[test]
fn from_c() {
    let said = run("tests/test.c", &[]);
    assert!(said.trim_end().ends_with("done"), "{said}");
}

#[test]
fn the_example_in_c() {
    assert_eq!(run("examples/hello.c", &["demo"]).trim_end(), "bob says: hi alice");
}

#[test]
fn the_header_is_cpp_too() {
    let cc = compiler(true);
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("header.cpp");
    std::fs::write(&file, "#include \"cxn.h\"\nint main() { return cxn_version() == nullptr; }\n")
        .unwrap();
    let mut c = cc.to_command();
    c.current_dir(env!("CARGO_TARGET_TMPDIR"));
    let (inc, only) = if cc.is_like_msvc() { ("/I", "/c") } else { ("-I", "-c") };
    done(c.arg(inc).arg(here().join("include")).arg(only).arg(&file));
}

#[test]
fn from_python() {
    let python = if cfg!(windows) { "python" } else { "python3" };
    let mut c = Command::new(python);
    c.arg(here().join("examples/hello.py")).arg("demo").env("CXN_LIB", library());
    assert_eq!(done(&mut c).trim_end(), "bob says: hi alice");
}

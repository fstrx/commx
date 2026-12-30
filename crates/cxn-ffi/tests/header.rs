//! `include/cxn.h` is made from the code. After changing that:
//! `CXN_HEADER=write cargo test -p cxn-ffi --test header`

#[test]
fn the_header_is_current() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let config = cbindgen::Config::from_file(format!("{dir}/cbindgen.toml")).unwrap();
    let made = cbindgen::Builder::new()
        .with_config(config)
        .with_src(format!("{dir}/src/lib.rs"))
        .generate()
        .unwrap();
    let mut text = Vec::new();
    made.write(&mut text);
    let text = tidy(&String::from_utf8(text).unwrap());
    let path = format!("{dir}/include/cxn.h");
    if std::env::var_os("CXN_HEADER").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let there = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert!(there == text, "cxn.h is out of date; see the top of this file");
}

/// Comments the way C programmers write them, without what only Rust wants to
/// know about pointers.
fn tidy(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().map(str::trim_end);
    while let Some(line) = lines.next() {
        let pad = &line[..line.len() - line.trim_start().len()];
        if line.trim_start() != "/*" {
            // `-1` alone goes wrong in `x -CXN_FAILED`.
            match line.strip_prefix("#define ").and_then(|l| l.split_once(" -")) {
                Some((name, n)) => out += &format!("#define {name} (-{n})"),
                None => out += &line.replace("#endif // __cplusplus", "#endif"),
            }
            out.push('\n');
            continue;
        }
        let mut words: Vec<_> = lines.by_ref().map(str::trim).take_while(|l| *l != "*/").collect();
        if let Some(at) = words.iter().position(|l| *l == "# Safety") {
            words.truncate(at.saturating_sub(1));
        }
        let all = words.join(&format!("\n{pad} * ")).replace("* \n", "*\n");
        out += &format!("{pad}/* {all} */\n");
    }
    out
}

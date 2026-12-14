use super::{Path, fs, rust_files};

#[test]
fn ui_state_has_a_single_owner() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(!files.is_empty());
    files.sort();
    let mut found = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).expect("read source");
        for (i, line) in text.lines().enumerate() {
            for token in line.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if matches!(token, "Mutex" | "RwLock" | "RefCell" | "Cell" | "thread_local") {
                    let path = file.strip_prefix(&src).unwrap();
                    found.push(format!("{}:{}: {token}", path.display(), i + 1));
                }
            }
        }
    }
    assert!(found.is_empty(), "Keep mutable data on State:\n{}", found.join("\n"));
}

use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn write_demo_crate(dir: &Path, with_attr: bool) {
    let cargo_toml = r#"[package]
name = "lic_demo"
version = "0.1.0"
edition = "2021"
"#;
    let attr_line = if with_attr {
        "#[obf(virtualize)]\n"
    } else {
        ""
    };
    let lib_rs = format!(
        r#"fn mix_round(acc: u64, b: u8) -> u64 {{
    acc.rotate_left(5).wrapping_add((b as u64) ^ 0xA5u64)
}}

{attr_line}pub fn verify_license(key: &[u8], tag: &str, rounds: u8) -> u64 {{
    let mut acc: u64 = 0x7331_CAFE_BABE_1337u64;
    if key.len() == 0 || tag.as_bytes().len() == 0 {{
        return 0u64;
    }}
    for i in 0..rounds {{
        let b = key[(i as usize) % key.len()];
        let t = tag.as_bytes()[(i as usize) % tag.as_bytes().len()];
        acc = mix_round(acc, b ^ t);
    }}
    acc ^ (rounds as u64)
}}

pub fn fast_public_add(a: u64, b: u64) -> u64 {{
    a.wrapping_add(b).wrapping_add(445566u64)
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn test_verify_license_behavior() {{
        let v1 = verify_license(b"RUSOB-KEY", "ENT", 6);
        let v2 = verify_license(b"RUSOB-KEY", "PRO", 6);
        let v3 = verify_license(b"", "ENT", 6);
        assert_ne!(v1, 0);
        assert_ne!(v1, v2);
        assert_eq!(v3, 0);
        assert_eq!(fast_public_add(10, 20), 445596);
    }}
}}
"#
    );

    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
    std::fs::write(dir.join("src/lib.rs"), lib_rs).expect("write src/lib.rs");
}

#[test]
fn test_cli_virtualize_high_preset_with_obfuscate_interpreter_and_rename_hostcall() {
    let dir = tempdir().expect("tempdir");
    let src_dir = dir.path().join("src_proj");
    let out_dir = dir.path().join("out_proj");
    let cfg_path = dir.path().join("rusob.toml");
    let map_path = dir.path().join("mapping.json");

    write_demo_crate(&src_dir, true);

    let toml_cfg = r#"[general]
level = "high"
seed = 778899

[server_split]
manifest_output = "target/server_manifest.json"

[virtualize]
obfuscate_interpreter = true
encrypt_bytecode = true
integrity_check = true
anti_debug_hook = true
"#;
    std::fs::write(&cfg_path, toml_cfg).expect("write rusob.toml");

    let out = Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
        .arg("obfuscate")
        .arg(&src_dir)
        .arg("-o")
        .arg(&out_dir)
        .arg("-c")
        .arg(&cfg_path)
        .arg("--mapping-output")
        .arg(&map_path)
        .arg("--check")
        .arg("--test")
        .output()
        .expect("run rust-obfuscator");

    assert!(
        out.status.success(),
        "rust-obfuscator failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let obf_lib = std::fs::read_to_string(out_dir.join("src/lib.rs")).expect("read obf lib.rs");
    assert!(
        obf_lib.contains("BYTE_POOL_"),
        "expected stealth embedded VM arena in:\n{obf_lib}"
    );
    assert!(
        obf_lib.contains("dispatch_frame_"),
        "expected stealth VM core interpreter symbol in:\n{obf_lib}"
    );
    assert!(
        !obf_lib.contains("__OBF_VM_")
            && !obf_lib.contains("_vm_core_exec_")
            && !obf_lib.contains("__vm_host_"),
        "stealth_names=true in high preset must not emit classic __OBF_VM_/_vm_core_exec_/__vm_host_ markers:\n{obf_lib}"
    );
    assert!(
        !obf_lib.contains("obf(virtualize)"),
        "attribute should be stripped:\n{obf_lib}"
    );
    assert!(
        !obf_lib.contains("7331_CAFE")
            && !obf_lib.contains("7331cafe")
            && !obf_lib.contains("8298732070697833271"),
        "original 64-bit magic constant leaked into generated source:\n{obf_lib}"
    );
    // Selective mode must NOT virtualize fast_public_add when #[obf(virtualize)] is used.
    // Note NumericPass transforms 445566 into MBA, whereas unit count in META is 1.
    assert!(
        obf_lib.contains("; 1usize]"),
        "expected exactly 1 virtualized function in META table:\n{obf_lib}"
    );
}

#[test]
fn test_cli_no_vm_suppresses_virtualize_attribute() {
    let dir = tempdir().expect("tempdir");
    let src_dir = dir.path().join("src_proj");
    let out_dir = dir.path().join("out_proj");
    let map_path = dir.path().join("mapping.json");

    write_demo_crate(&src_dir, true);

    let out = Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
        .arg("obfuscate")
        .arg(&src_dir)
        .arg("-o")
        .arg(&out_dir)
        .arg("--level")
        .arg("medium")
        .arg("--seed")
        .arg("42")
        .arg("--no-vm")
        .arg("--mapping-output")
        .arg(&map_path)
        .arg("--check")
        .arg("--test")
        .output()
        .expect("run rust-obfuscator --no-vm");

    assert!(
        out.status.success(),
        "rust-obfuscator --no-vm failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let obf_lib = std::fs::read_to_string(out_dir.join("src/lib.rs")).expect("read obf lib.rs");
    assert!(
        !obf_lib.contains("__OBF_VM_ARENA_") && !obf_lib.contains("BYTE_POOL_"),
        "--no-vm should suppress virtualization:\n{obf_lib}"
    );
    assert!(
        !obf_lib.contains("obf(virtualize)"),
        "#[obf(virtualize)] attribute must still be stripped:\n{obf_lib}"
    );
}

#[test]
fn test_cli_global_virtualize_flag() {
    let dir = tempdir().expect("tempdir");
    let src_dir = dir.path().join("src_proj");
    let out_dir = dir.path().join("out_proj");
    let map_path = dir.path().join("mapping.json");

    write_demo_crate(&src_dir, false);

    let out = Command::new(env!("CARGO_BIN_EXE_rust-obfuscator"))
        .arg("obfuscate")
        .arg(&src_dir)
        .arg("-o")
        .arg(&out_dir)
        .arg("--level")
        .arg("low")
        .arg("--seed")
        .arg("55")
        .arg("--virtualize")
        .arg("--mapping-output")
        .arg(&map_path)
        .arg("--check")
        .arg("--test")
        .output()
        .expect("run rust-obfuscator --virtualize");

    assert!(
        out.status.success(),
        "rust-obfuscator --virtualize failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let obf_lib = std::fs::read_to_string(out_dir.join("src/lib.rs")).expect("read obf lib.rs");
    assert!(
        obf_lib.contains("BYTE_POOL_") || obf_lib.contains("__OBF_VM_ARENA_"),
        "--virtualize should emit VM arena:\n{obf_lib}"
    );
    // In global mode without attributes, all 3 eligible fns (`mix_round`, `verify_license`, `fast_public_add`) virtualize.
    assert!(
        obf_lib.contains("; 3usize]"),
        "expected all 3 eligible functions virtualized in global mode:\n{obf_lib}"
    );
}

use std::path::Path;
use std::process::Command;

use meduza_np_protocol::group::{GroupManifest, TrustStore, LEGACY_NO_EXPIRY};
use meduza_np_updater::{engine::Available, meta, sig};
use serde_json::{json, Value};

fn command(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_meduza-np-release"))
        .args(args)
        .env("SOURCE_DATE_EPOCH", "1794867562") // 2026-11-16T22:19:22Z
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .output()
        .unwrap()
}

fn run(args: &[&str]) {
    let result = command(args);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
}

#[test]
fn real_group_cli_signs_pages_parts_for_changed_and_reused_packages() {
    let root = std::env::temp_dir().join(format!("mnp-pages-group-{}", std::process::id()));
    let dist = root.join("dist");
    let bin = root.join("bin");
    let site = root.join("site");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("meduza-np-planner"), b"fixture executable").unwrap();
    run(&[
        "package",
        "--package",
        "meduza-np-planner",
        "--version",
        "1.0.0",
        "--platform",
        "linux/amd64",
        "--bin-dir",
        bin.to_str().unwrap(),
        "--out",
        dist.to_str().unwrap(),
    ]);
    let matrix = root.join("matrix.json");
    let key = sig::generate_key().unwrap();
    let secret = root.join("release.key");
    std::fs::write(&secret, sig::encode_secret(&key)).unwrap();
    let trust = TrustStore { format_version: 1, threshold: 1, keys: vec![sig::trusted_key(&key.verifying_key(), None)] };
    let mut manifests = Vec::new();
    for sequence in 1..=2 {
        let version = format!("v{sequence}.0.0");
        let record = json!({"meduza-np-planner":{"changed":sequence == 1,"version":"1.0.0","fingerprint":"fixed","reusedFromGroup":if sequence == 1 {None} else {Some("v1.0.0")}}});
        std::fs::write(&matrix, serde_json::to_vec(&record).unwrap()).unwrap();
        let previous = site.join("releases/v1.0.0/manifest.json");
        let count = sequence.to_string();
        let mut args = vec![
            "group",
            "--group-version",
            &version,
            "--sequence",
            &count,
            "--commit",
            "abc",
            "--matrix",
            matrix.to_str().unwrap(),
            "--artifacts",
            dist.to_str().unwrap(),
            "--url-base",
            "https://github.com/o/r/releases/download/v1",
            "--pages-url",
            "https://pages.example/project",
            "--site",
            site.to_str().unwrap(),
            "--platforms",
            "linux/amd64",
            "--key",
            secret.to_str().unwrap(),
        ];
        if sequence == 2 {
            args.extend(["--baseline", previous.to_str().unwrap()]);
        }
        run(&args);
        let path = site.join(format!("releases/{version}/manifest.json"));
        let raw = std::fs::read(&path).unwrap();
        let pointer = std::fs::read(site.join("channels/stable.json")).unwrap();
        for bytes in [&raw, &pointer] {
            assert!(serde_json::from_slice::<Value>(bytes).unwrap().get("expiresAt").is_none());
        }
        let signature = std::fs::read(path.with_extension("json.sig")).unwrap();
        sig::verify(&raw, &signature, &trust, 0).unwrap();
        let group: GroupManifest = serde_json::from_slice(&raw).unwrap();
        let artifact = &group.packages[0].artifacts[0];
        assert!(artifact.url.starts_with("https://pages.example/project/packages/"));
        assert!(!artifact.chunks.is_empty());
        for part in &artifact.chunks {
            meduza_np_updater::store::verify_file(&site.join(&part.url), part.size, &part.sha256).unwrap();
        }
        manifests.push(group);
    }
    assert_eq!(manifests[0].packages[0].artifacts, manifests[1].packages[0].artifacts);
    assert_eq!(manifests[1].packages[0].reused_from_group.as_deref(), Some("v1.0.0"));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn deadlines_are_opt_in_and_a_legacy_feed_can_upgrade_after_expiry() {
    let root = std::env::temp_dir().join(format!("mnp-group-expiry-{}", std::process::id()));
    let site = root.join("site");
    let key = sig::generate_key().unwrap();
    let secret = root.join("test.key");
    let matrix = root.join("matrix.json");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&secret, sig::encode_secret(&key)).unwrap();
    std::fs::write(root.join("meduza-np-updater"), b"fixture executable").unwrap();
    std::fs::write(&matrix, br#"{"meduza-np-updater":{"changed":true,"version":"0.5.0","fingerprint":"fixed"}}"#).unwrap();
    let dist = root.to_str().unwrap();
    run(&[
        "package",
        "--package",
        "meduza-np-updater",
        "--version",
        "0.5.0",
        "--platform",
        "linux/amd64",
        "--bin-dir",
        dist,
        "--out",
        dist,
    ]);
    let source = meta::Source::new(site.to_str().unwrap()).unwrap();
    let trust = TrustStore { format_version: 1, threshold: 1, keys: vec![sig::trusted_key(&key.verifying_key(), None)] };
    let check = |now_unix| {
        meta::check(&meta::CheckInput {
            source: &source,
            trust: &trust,
            channel: "stable",
            pinned: None,
            last_sequence: None,
            now_unix,
            tmp_dir: &root.join("tmp"),
        })
    };
    let common = ["--site", site.to_str().unwrap(), "--channel", "stable", "--key", secret.to_str().unwrap()];
    let deadline = 1_794_867_562 + 30 * 86_400;
    for (sequence, days, expected) in
        [(1, Some("30"), Some("2026-12-16T22:19:22Z")), (2, None, Some(LEGACY_NO_EXPIRY)), (3, Some("0"), None)]
    {
        let version = format!("v0.5.{sequence}");
        let count = sequence.to_string();
        let previous = site.join(format!("releases/v0.5.{}/manifest.json", sequence - 1));
        let mut args = vec![
            "group",
            "--matrix",
            matrix.to_str().unwrap(),
            "--commit",
            "abc",
            "--artifacts",
            dist,
            "--platforms",
            "linux/amd64",
            "--url-base",
            "packages",
        ];
        args.extend(["--group-version", &version, "--sequence", &count]);
        args.extend(common);
        if sequence > 1 {
            args.extend(["--baseline", previous.to_str().unwrap()]);
        }
        if let Some(days) = days {
            args.extend(["--expires-days", days]);
        }
        run(&args);
        let verified = check(deadline - 1).unwrap();
        assert_eq!(verified.manifest.expires_at.as_deref(), expected);
        assert_eq!(verified.pointer.as_ref().unwrap().expires_at.as_deref(), expected);
        if sequence == 1 {
            assert_eq!(check(deadline).unwrap_err().code, "metadata-expired");
        } else {
            assert_eq!(Available::from(&check(deadline + 365 * 86_400).unwrap()).for_display().expires_at, None);
        }
    }
    let mut pointer = vec!["sign-pointer", "--group-version", "v0.5.3", "--sequence", "3"];
    pointer.extend(common);
    for bad in ["oops", "-1", "4294967295"] {
        let result = command(&[&pointer[..], &["--expires-days", bad]].concat());
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("--expires-days"));
    }
    run(&[&pointer[..], &["--expires-days", "30"]].concat());
    assert_eq!(check(deadline).unwrap_err().code, "metadata-expired");
    run(&pointer);
    assert_eq!(check(deadline).unwrap().pointer.unwrap().expires_at, None);
    std::fs::remove_dir_all(root).unwrap();
}

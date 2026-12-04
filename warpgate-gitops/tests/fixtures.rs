use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use warpgate_common::ProviderId;
use warpgate_gitops::plan::{Current, Prune, format_plan, plan};
use warpgate_gitops::validate::check_files;
use warpgate_gitops::{format_json, format_text, read_files};

/// `BLESS=1` writes the actual output instead of comparing
fn assert_golden(expected: &Path, actual: &str) {
    if std::env::var_os("BLESS").is_some() {
        fs::write(expected, actual).unwrap();
        return;
    }
    let expected_text = fs::read_to_string(expected)
        .unwrap_or_else(|e| panic!("{}: {e}; run with BLESS=1", expected.display()));
    assert_eq!(actual, expected_text, "{}", expected.display());
}

/// The files and directories of resources in `dir`, each next to a
/// `.expected` file
fn fixtures(dir: &str) -> Vec<PathBuf> {
    let mut fixtures: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension() != Some(OsStr::new("expected")))
        .collect();
    fixtures.sort();
    assert!(!fixtures.is_empty());
    fixtures
}

/// Every entry in `tests/fixtures/invalid` is expected to fail with its errors
#[test]
fn invalid_fixtures() {
    for fixture in fixtures("tests/fixtures/invalid") {
        let files = read_files(std::slice::from_ref(&fixture)).unwrap();
        let Err(diagnostics) = check_files(&files) else {
            panic!("{} is valid", fixture.display());
        };
        assert_golden(
            &fixture.with_extension("expected"),
            &format_text(&diagnostics),
        );
    }
}

#[test]
fn json_output() {
    let files = read_files(&["tests/fixtures/invalid/unknown-fields.yaml".into()]).unwrap();
    let json =
        serde_json::to_string_pretty(&format_json(&check_files(&files).unwrap_err())).unwrap();
    assert_golden(
        Path::new("tests/fixtures/invalid/unknown-fields.json.expected"),
        &format!("{json}\n"),
    );
}

#[test]
fn valid_fixtures() {
    let files = read_files(&["tests/fixtures/valid".into()]).unwrap();
    assert!(!files.is_empty());
    assert!(check_files(&files).unwrap().notes.is_empty());
}

#[test]
fn plan_display_sorts_names_naturally_within_each_kind() {
    let files = [
        ("Role", "role10"),
        ("Role", "role2"),
        ("TargetGroup", "servers"),
    ]
    .map(|(kind, name)| {
        (
            PathBuf::from(format!("{name}.yaml")),
            format!(
                "apiVersion: warpgate/v1\nkind: {kind}\nmetadata: {{ name: {name} }}\nspec: {{}}\n"
            ),
        )
    });
    let checked = check_files(&files).unwrap();
    let plan = plan(
        ProviderId::GITOPS,
        &checked.resources,
        &Current::default(),
        Prune::Off,
    );

    assert_eq!(
        format_plan(&plan).lines().take(3).collect::<Vec<_>>(),
        [
            "create TargetGroup servers",
            "create Role role2",
            "create Role role10"
        ]
    );
    assert_eq!(
        plan.changes
            .iter()
            .map(|change| change.name())
            .collect::<Vec<_>>(),
        ["servers", "role10", "role2"]
    );
}

/// Every entry in `tests/fixtures/notes` is expected to be valid, with its notes
#[test]
fn note_fixtures() {
    for fixture in fixtures("tests/fixtures/notes") {
        let files = read_files(std::slice::from_ref(&fixture)).unwrap();
        let checked = check_files(&files)
            .unwrap_or_else(|errors| panic!("{}: {}", fixture.display(), format_text(&errors)));
        assert_golden(
            &fixture.with_extension("expected"),
            &format_text(&checked.notes),
        );
    }
}

/// A ConfigMap volume links each file to `..data/`, itself a link to a
/// timestamped directory
#[cfg(unix)]
#[test]
fn configmap_mount_is_read_once() {
    use std::os::unix::fs::symlink;

    let mount = Path::new(env!("CARGO_TARGET_TMPDIR")).join("configmap");
    let _ = fs::remove_dir_all(&mount);
    fs::create_dir_all(mount.join("..2026_10_14")).unwrap();
    fs::copy(
        "tests/fixtures/valid/every-field.yaml",
        mount.join("..2026_10_14/every-field.yaml"),
    )
    .unwrap();
    symlink("..2026_10_14", mount.join("..data")).unwrap();
    symlink("..data/every-field.yaml", mount.join("every-field.yaml")).unwrap();

    let files = read_files(&[mount.clone()]).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].0, mount.join("every-field.yaml"));
    assert!(check_files(&files).is_ok());
}

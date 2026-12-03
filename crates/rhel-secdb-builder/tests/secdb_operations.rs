use rhel_crypto::{self as crypto, BundleHistory};
use rhel_secdb_core::{archive::resolve_readable_db, delivery};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::tempdir;

fn cli(dir: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_rhel-secdb"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn build_from_local_advisory_and_export_verifiable_edition() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("cpe.json"), br#"{"data":{}}"#).unwrap();
    let advisory = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cve-2022-3602.json"
    );
    cli(
        dir,
        &[
            "build",
            "--output",
            "edition.sqlite.zst",
            "--source",
            "Red Hat CSAF fixture",
            "--edition",
            "release-1",
            "--repo-cpe-url",
            "cpe.json",
            "--csaf-file",
            advisory,
            "--skip-vex",
            "--skip-advisories",
            "--skip-repodata",
        ],
    );
    let built = dir.join("edition.sqlite.zst");
    let (_guard, path) = resolve_readable_db(&built).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    let (at, source, edition): (String, String, String) = db
        .query_row("SELECT built_at,source,edition FROM secdb_build", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert!(at.parse::<jiff::Timestamp>().is_ok());
    assert_eq!(
        (source.as_str(), edition.as_str()),
        ("Red Hat CSAF fixture", "release-1")
    );
    assert!(db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cves WHERE cve_id='CVE-2022-3602')",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap());
    assert!(cli(dir, &["stats", "--db", "edition.sqlite.zst"]).contains("Edition: release-1"));
    let fresh = || {
        let mut seed = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        crypto::SigningKey::from_bytes(&seed)
    };
    let root = fresh();
    let signer = fresh();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity: crypto::Validity {
            created_at: now - 1,
            expires_at: now + 600,
        },
        active: [(crypto::key_id(&signer), crypto::Role::Bundle)].into(),
        revoked: Default::default(),
    }
    .sign(&root)
    .unwrap();
    for (name, data) in [
        (
            "root.pub",
            serde_json::to_value(crypto::key_id(&root))
                .unwrap()
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
        ("policy.json", crypto::encode(&policy).unwrap()),
        ("test.seed", signer.to_bytes().to_vec()),
    ] {
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    cli(
        dir,
        &[
            "export",
            "--db",
            "edition.sqlite.zst",
            "--output",
            "current.secdb",
            "--sequence",
            "12",
            "--signing-key",
            "test.seed",
            "--trust-dir",
            ".",
        ],
    );
    let file = fs::read(dir.join("current.secdb")).unwrap();
    let (manifest, bytes) = delivery::split(&file).unwrap();
    assert_eq!(bytes, fs::read(built).unwrap());
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let trusted = rhel_trust_store::LocalPolicy::open(dir)
        .unwrap()
        .current(time)
        .unwrap();
    let signed = crypto::decode_bundle(manifest.as_bytes()).unwrap();
    let previous = BundleHistory::default();
    let mut checked = signed.verify_bundle(&trusted, time, &previous).unwrap();
    assert_eq!(checked.manifest().snapshot_id, "secdb");
    assert_eq!(checked.manifest().sequence_number, 12);
    checked.verify_blob(crypto::sha256(bytes), bytes).unwrap();
    checked.finish(&trusted, time, &previous).unwrap();
}

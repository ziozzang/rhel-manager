use rhel_crypto::{self as crypto, Document};
use std::{
    env, fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn cli_installs_only_signed_releases_and_rechecks_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let exe = path.join("rhel-sec-server");
    let original = fs::read(env!("CARGO_BIN_EXE_rhel-sec-server")).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_rhel-sec-server"), &exe).unwrap();
    let trust = path.join("trust");
    fs::create_dir(&trust).unwrap();
    fs::set_permissions(&trust, fs::Permissions::from_mode(0o700)).unwrap();
    let key = || {
        let mut bytes = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        crypto::SigningKey::from_bytes(&bytes)
    };
    let root = key();
    let publisher = key();
    let other = key();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let validity = crypto::Validity {
        created_at: now - 5,
        expires_at: now + 600,
    };
    let policy = crypto::KeyPolicy {
        validity,
        generation: 1,
        active: [
            (crypto::key_id(&publisher), crypto::Role::ServerRelease),
            (crypto::key_id(&other), crypto::Role::Bundle),
        ]
        .into(),
        revoked: Default::default(),
    }
    .sign(&root)
    .unwrap();
    fs::write(
        trust.join("root.pub"),
        serde_json::to_value(crypto::key_id(&root))
            .unwrap()
            .as_str()
            .unwrap(),
    )
    .unwrap();
    fs::write(trust.join("policy.json"), crypto::encode(&policy).unwrap()).unwrap();
    for name in ["root.pub", "policy.json"] {
        fs::set_permissions(trust.join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let name = format!("rhel-sec-server-{}-{}", env::consts::OS, env::consts::ARCH);
    // A real executable plus an inert suffix keeps the installed test CLI callable.
    let mut new = original.clone();
    new.extend_from_slice(b"signed fixture");
    let manifest = serde_json::json!({"version":"9.0.0","assets":[{"name":name,"url":name}]});
    fs::write(path.join("latest.json"), manifest.to_string()).unwrap();
    fs::write(path.join(&name), &new).unwrap();
    let descriptor = crypto::ServerRelease {
        validity,
        version: "9.0.0".into(),
        os: env::consts::OS.into(),
        arch: env::consts::ARCH.into(),
        asset_name: name.clone(),
        asset_sha256: crypto::sha256(&new),
        binary_sha256: crypto::sha256(&new),
    };
    let proof = |release: crypto::ServerRelease, key: &crypto::SigningKey| {
        crypto::encode(&release.sign(key, policy.clone()).unwrap()).unwrap()
    };
    let sig = path.join(format!("{name}.sig"));
    let run = |action| {
        Command::new(&exe)
            .current_dir(path)
            .env("RHEL_TRUST_DIR", &trust)
            .env_remove("RHEL_SKIP_UPDATE")
            .args([
                action,
                "--addr",
                "127.0.0.1:0",
                "--update-url",
                "latest.json",
            ])
            .output()
            .unwrap()
    };
    let reject = || {
        assert!(!run("--self-update").status.success());
        assert_eq!(
            crypto::sha256(&fs::read(&exe).unwrap()),
            crypto::sha256(&original)
        );
        assert!(!exe.with_extension("prev").exists());
    };
    reject();
    fs::write(&sig, proof(descriptor.clone(), &other)).unwrap();
    reject();
    for mismatch in [
        crypto::ServerRelease {
            version: "8.0.0".into(),
            ..descriptor.clone()
        },
        crypto::ServerRelease {
            arch: "unknown".into(),
            ..descriptor.clone()
        },
        crypto::ServerRelease {
            binary_sha256: crypto::sha256(b"other"),
            ..descriptor.clone()
        },
    ] {
        fs::write(&sig, proof(mismatch, &publisher)).unwrap();
        reject();
    }
    fs::write(&sig, proof(descriptor.clone(), &publisher)).unwrap();
    fs::write(path.join(&name), b"changed").unwrap();
    reject();
    fs::write(path.join(&name), &new).unwrap();
    let result = run("--self-update");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        crypto::sha256(&fs::read(&exe).unwrap()),
        crypto::sha256(&new)
    );
    assert!(!run("--rollback-update").status.success());
    let old_hash = crypto::sha256(&original);
    let receipt = exe.with_extension(format!("{}.sig", rhel_core::sha256::sha256_hex(&original)));
    fs::write(
        receipt,
        proof(
            crypto::ServerRelease {
                version: "0.1.0".into(),
                binary_sha256: old_hash,
                asset_sha256: old_hash,
                ..descriptor
            },
            &publisher,
        ),
    )
    .unwrap();
    assert!(run("--rollback-update").status.success());
    assert_eq!(crypto::sha256(&fs::read(exe).unwrap()), old_hash);
}

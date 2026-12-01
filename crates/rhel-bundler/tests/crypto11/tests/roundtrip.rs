use crypto::Document;
use rhel_bundler::airgap::{
    self, Clock, Error, Limits, Manifest, RpmTrust, Signer, Validity, Verifier,
};
use rhel_cas::{Repository, StageEvidence, Store};
use rhel_crypto as crypto;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::Command,
};

struct Keys {
    key: crypto::SigningKey,
    policy: crypto::TrustedPolicy,
}
impl Keys {
    fn new() -> Self {
        let root = crypto::SigningKey::from_bytes(&[1; 32]);
        let key = crypto::SigningKey::from_bytes(&[2; 32]);
        let signed = crypto::KeyPolicy {
            generation: 1,
            validity: crypto::Validity {
                created_at: CREATED - 10,
                expires_at: CREATED + 1000,
            },
            active: BTreeMap::from([(crypto::key_id(&key), crypto::Role::Bundle)]),
            revoked: BTreeSet::new(),
        }
        .sign(&root)
        .unwrap();
        let policy = crypto::Root::from_public(crypto::key_id(&root))
            .unwrap()
            .restore(signed)
            .unwrap();
        Self { key, policy }
    }
}
impl Signer for Keys {
    fn sign(&self, m: &Manifest) -> airgap::Result<Vec<u8>> {
        let payload: crypto::BundleManifest =
            serde_json::from_slice(&serde_json::to_vec(m).unwrap()).unwrap();
        let signed = payload
            .sign(&self.key, self.policy.checkpoint().clone())
            .unwrap();
        Ok(crypto::encode(&signed).unwrap())
    }
}
impl Verifier for Keys {
    fn authenticate(
        &self,
        wire: &[u8],
        now: u64,
        previous: rhel_cas::Checkpoint,
    ) -> airgap::Result<Manifest> {
        let fail = |e: crypto::Error| match e {
            crypto::Error::Expired(_) => Error::Expired,
            crypto::Error::Sequence => Error::Store(rhel_cas::Error::Sequence),
            crypto::Error::TimeRollback => Error::Store(rhel_cas::Error::TimeRollback),
            other => Error::Signature(other.to_string()),
        };
        let signed = crypto::decode_bundle(wire).map_err(fail)?;
        let verified = signed
            .verify_bundle(
                &self.policy,
                now,
                &crypto::BundleHistory::from_checkpoint(
                    previous.sequence_number,
                    previous.created_at,
                ),
            )
            .map_err(fail)?;
        Ok(serde_json::from_value(serde_json::to_value(verified.manifest()).unwrap()).unwrap())
    }
}
struct Time(Cell<u64>);
impl Clock for Time {
    fn now(&self) -> airgap::Result<u64> {
        Ok(self.0.get())
    }
}
const CREATED: u64 = 1700000000;
fn command(prog: &str, args: &[&str]) -> String {
    let out = Command::new(prog)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{prog} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
struct Fixture {
    tmp: tempfile::TempDir,
    repo: Repository,
    store: Store,
    keys: Keys,
    rpm: RpmTrust,
    clock: Time,
}
impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let mut rpms: Vec<PathBuf> = fs::read_dir(
            std::env::var_os("RHM_RPM_FIXTURES").expect("Rocky RPM fixture directory required"),
        )
        .unwrap()
        .map(|p| p.unwrap().path())
        .filter(|p| p.extension().is_some_and(|s| s == "rpm"))
        .collect();
        rpms.sort();
        assert_eq!(rpms.len(), 2);
        let module = tmp.path().join("input.yaml");
        fs::write(&module, include_bytes!("stream.yaml")).unwrap();
        let updates = tmp.path().join("updateinfo.xml");
        fs::write(
            &updates,
            b"<updates><update type='security'><id>RHM-TEST-1</id></update></updates>",
        )
        .unwrap();
        let repo = Repository::generate_with_updateinfo(
            tmp.path(),
            &rpms,
            Some(&module),
            Some(&updates),
            CREATED,
        )
        .unwrap();
        let db = tmp.path().join("vendordb");
        fs::create_dir(&db).unwrap();
        command(
            "rpmkeys",
            &[
                "--dbpath",
                db.to_str().unwrap(),
                "--import",
                "/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9",
            ],
        );
        let rpm = RpmTrust::new(&db).unwrap();
        let store = Store::open(&tmp.path().join("cas")).unwrap();
        Self {
            tmp,
            repo,
            store,
            keys: Keys::new(),
            rpm,
            clock: Time(Cell::new(CREATED + 10)),
        }
    }
    fn bundle(&self, n: u64) -> Vec<u8> {
        airgap::export(
            Vec::new(),
            &self.repo,
            n,
            Validity {
                created_at: CREATED,
                expires_at: CREATED + 100,
            },
            &self.keys,
        )
        .unwrap()
    }
    fn import(&self, bytes: &[u8]) -> airgap::Result<airgap::Imported> {
        airgap::import(
            bytes,
            &self.store,
            &self.keys,
            &self.rpm,
            &self.clock,
            Limits::default(),
        )
    }
}
// Alter one member while retaining a well-formed tar and zstd stream.
fn change(
    bytes: &[u8],
    wanted: impl Fn(&str) -> bool,
    mut edit: impl FnMut(&mut Vec<u8>),
) -> Vec<u8> {
    let mut archive = tar::Archive::new(zstd::Decoder::new(bytes).unwrap());
    let mut out = tar::Builder::new(zstd::Encoder::new(Vec::new(), 1).unwrap());
    let mut changed = false;
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        let mut h = entry.header().clone();
        let mut data = vec![];
        entry.read_to_end(&mut data).unwrap();
        if !changed && wanted(&path) {
            edit(&mut data);
            changed = true;
        }
        h.set_size(data.len() as u64);
        h.set_cksum();
        out.append(&h, data.as_slice()).unwrap();
    }
    assert!(changed);
    out.into_inner().unwrap().finish().unwrap()
}

#[test]
fn offline_install_from_verified_snapshot() {
    let t = Fixture::new();
    let result = t.import(&t.bundle(1)).unwrap();
    assert_eq!(result.snapshot_id, t.repo.id());
    assert!(result
        .warnings
        .iter()
        .any(|w| w.package.starts_with("which-") && w.requirement.contains("libc.so")));
    let stage = t.store.channels().join("stage").canonicalize().unwrap();
    assert!(stage.ends_with(&result.snapshot_id));
    let metadata = fs::read_to_string(stage.join("repodata/repomd.xml")).unwrap();
    assert!(metadata.contains("repodata/updateinfo.xml.gz"));
    let compressed = stage.join("repodata/updateinfo.xml.gz");
    assert_eq!(
        command("gzip", &["-cd", compressed.to_str().unwrap()]).as_bytes(),
        fs::read(t.tmp.path().join("updateinfo.xml")).unwrap()
    );
    let location = format!("--repofrompath=sealed,file://{}", stage.display());
    let root = t.tmp.path().join("installroot");
    let root_opt = format!("--installroot={}", root.display());
    let args = [
        "-y",
        "--releasever=9",
        &root_opt,
        "--disablerepo=*",
        &location,
        "--enablerepo=sealed",
        "--setopt=sealed.gpgcheck=1",
        "--setopt=sealed.gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9",
        "--setopt=install_weak_deps=False",
        "--setopt=module_platform_id=platform:el9",
    ];
    let dnf = |tail: &[&str]| command("dnf", &[args.as_slice(), tail].concat());
    dnf(&["makecache"]);
    assert_eq!(
        dnf(&["-q", "repoquery", "--qf", "%{name}"])
            .lines()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["tzdata", "which"])
    );
    let oracle = t.tmp.path().join("oracle");
    fs::create_dir(&oracle).unwrap();
    for rpm in fs::read_dir(std::env::var_os("RHM_RPM_FIXTURES").unwrap()).unwrap() {
        let rpm = rpm.unwrap();
        fs::copy(rpm.path(), oracle.join(rpm.file_name())).unwrap();
    }
    command("createrepo_c", &[oracle.to_str().unwrap()]);
    let oracle_location = format!("--repofrompath=oracle,file://{}", oracle.display());
    let fields = "%{name}-%{epoch}:%{version}-%{release}.%{arch}";
    let conventional = command(
        "dnf",
        &[
            "-q",
            "--releasever=9",
            &root_opt,
            "--disablerepo=*",
            &oracle_location,
            "--enablerepo=oracle",
            "repoquery",
            "--qf",
            fields,
        ],
    );
    assert_eq!(dnf(&["-q", "repoquery", "--qf", fields]), conventional);
    assert!(dnf(&["module", "list", "rhmfixture"]).contains("stable"));
    dnf(&["install", "tzdata"]);
    assert!(
        command("rpm", &["--root", root.to_str().unwrap(), "-q", "tzdata"]).starts_with("tzdata-")
    );
    let pkg = t
        .repo
        .files()
        .keys()
        .find(|s| s.starts_with("Packages/"))
        .unwrap();
    let pool = t.tmp.path().join("cas/pool").join(&t.repo.files()[pkg]);
    assert_eq!(
        fs::metadata(pool).unwrap().ino(),
        fs::metadata(stage.join(pkg)).unwrap().ino()
    );
    assert!(!stage.join("install.sh").exists());
    t.store
        .promote_prod(StageEvidence {
            snapshot_id: result.snapshot_id,
            operator: "tester".into(),
            tested_hosts: 1,
            successful_hosts: 1,
        })
        .unwrap();
    assert_eq!(
        fs::canonicalize(stage).unwrap(),
        fs::canonicalize(t.store.channels().join("prod")).unwrap()
    );
}

#[test]
fn rejects_changed_signature_manifest_blob_and_metadata() {
    let t = Fixture::new();
    let bytes = t.bundle(1);
    for field in ["signature", "payload"] {
        let wire = change(
            &bytes,
            |p| p == "manifest.json",
            |b| {
                // Modify canonical bytes directly so the test retains canonical field order.
                if field == "signature" {
                    let start = b
                        .windows(13)
                        .rposition(|s| s == br#""signature":""#)
                        .unwrap()
                        + 13;
                    b[start] = if b[start] == b'0' { b'1' } else { b'0' };
                } else {
                    let start = b
                        .windows(19)
                        .position(|s| s == br#""sequence_number":1"#)
                        .unwrap()
                        + 18;
                    b[start] = b'2';
                }
            },
        );
        assert!(matches!(t.import(&wire), Err(Error::Signature(_))));
    }
    for delta in [-1, 1] {
        let changed = change(
            &bytes,
            |p| p.starts_with("repo/Packages/"),
            |b| {
                if delta < 0 {
                    b.pop();
                } else {
                    b.push(0);
                }
            },
        );
        assert!(matches!(
            t.import(&changed),
            Err(Error::Archive("unsigned RPM digest or length"))
        ));
    }
    for prefix in ["repo/Packages/", "repo/repodata/"] {
        let wire = change(&bytes, |p| p.starts_with(prefix), |b| b[0] ^= 1);
        assert!(matches!(
            t.import(&wire),
            Err(Error::Store(_) | Error::Archive(_))
        ));
    }
    assert_eq!(t.store.checkpoint().unwrap().sequence_number, 0);
    assert!(!t.store.channels().exists());
}

#[test]
fn rejects_replay_expiration_and_past_creation_after_restart() {
    let t = Fixture::new();
    let bytes = t.bundle(4);
    t.import(&bytes).unwrap();
    let reopened = Store::open(&t.tmp.path().join("cas")).unwrap();
    for old in [bytes.as_slice(), t.bundle(3).as_slice()] {
        assert!(matches!(
            airgap::import(old, &reopened, &t.keys, &t.rpm, &t.clock, Limits::default()),
            Err(Error::Store(rhel_cas::Error::Sequence))
        ));
    }
    let old =
        Repository::generate(t.tmp.path(), &package_paths(&t.repo), None, CREATED - 1).unwrap();
    let back = airgap::export(
        Vec::new(),
        &old,
        5,
        Validity {
            created_at: CREATED - 1,
            expires_at: CREATED + 100,
        },
        &t.keys,
    )
    .unwrap();
    assert!(matches!(
        t.import(&back),
        Err(Error::Store(rhel_cas::Error::TimeRollback))
    ));
    t.clock.0.set(CREATED + 100);
    assert!(matches!(t.import(&t.bundle(5)), Err(Error::Expired)));
    assert_eq!(reopened.checkpoint().unwrap().sequence_number, 4);
}
fn package_paths(repo: &Repository) -> Vec<PathBuf> {
    repo.files()
        .keys()
        .filter(|s| s.starts_with("Packages/"))
        .map(|p| repo.root().join(p))
        .collect()
}

#[test]
fn unsigned_and_foreign_rpms_are_quarantined() {
    let t = Fixture::new();
    let empty = t.tmp.path().join("emptydb");
    fs::create_dir(&empty).unwrap();
    let unknown = RpmTrust::new(&empty).unwrap();
    assert!(matches!(
        airgap::import(
            t.bundle(1).as_slice(),
            &t.store,
            &t.keys,
            &unknown,
            &t.clock,
            Limits::default()
        ),
        Err(Error::Rpm(_))
    ));
    let copy = t.tmp.path().join("unsigned.rpm");
    fs::copy(&package_paths(&t.repo)[0], &copy).unwrap();
    command("rpmsign", &["--delsign", copy.to_str().unwrap()]);
    let repo = Repository::generate(t.tmp.path(), &[copy], None, CREATED).unwrap();
    let bytes = airgap::export(
        Vec::new(),
        &repo,
        1,
        Validity {
            created_at: CREATED,
            expires_at: CREATED + 100,
        },
        &t.keys,
    )
    .unwrap();
    assert!(matches!(t.import(&bytes), Err(Error::Rpm(_))));
    assert_eq!(
        fs::read_dir(t.tmp.path().join("cas/quarantine"))
            .unwrap()
            .count(),
        2
    );
    assert!(!t.store.channels().exists());
}

#[test]
fn rechecks_expiry_before_publication_and_can_retry_interrupted_media() {
    struct Advancing(Cell<bool>);
    impl Clock for Advancing {
        fn now(&self) -> airgap::Result<u64> {
            Ok(if self.0.replace(true) {
                CREATED + 100
            } else {
                CREATED + 10
            })
        }
    }
    let t = Fixture::new();
    let bundle = t.bundle(1);
    assert!(t.import(&bundle[..bundle.len() / 2]).is_err());
    assert!(t.import(&bundle[..bundle.len() - 1]).is_err());
    let result = airgap::import(
        bundle.as_slice(),
        &t.store,
        &t.keys,
        &t.rpm,
        &Advancing(Cell::new(false)),
        Limits::default(),
    );
    assert!(
        matches!(result, Err(Error::Store(rhel_cas::Error::Authorization(reason))) if reason.contains("expired"))
    );
    assert_eq!(t.store.checkpoint().unwrap().sequence_number, 0);
    for d in ["snapshots", "pool"] {
        assert_eq!(
            fs::read_dir(t.tmp.path().join("cas").join(d))
                .unwrap()
                .count(),
            0
        );
    }
    assert_eq!(t.import(&bundle).unwrap().snapshot_id, t.repo.id());
}

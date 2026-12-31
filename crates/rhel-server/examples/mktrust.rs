//! 서버가 보안자료(Sec-DB)의 서명을 검증하는 데 필요한 신뢰 저장소와 서명 키를 만든다.
//!
//! 서버는 `RHEL_TRUST_DIR`가 가리키는 폴더에서 `root.pub`(뿌리 공개키)와 뿌리 키로
//! 서명된 `policy.json`을 읽는다. 그 정책이 위임 서명 키를 승인하고, 보안자료는 그
//! 위임 키로 서명한다(`rhel-secdb export --signing-key`). 위임 키가 유출되면 뿌리 키로
//! 폐기하고 새 위임 키를 발급할 수 있다 — 그래서 두 키를 나눈다.
//!
//! 쓰는 법:
//!
//! ```text
//! cargo run --release -p rhel-server --example mktrust -- <폴더> [유효기간(일)]
//! ```
//!
//! 만드는 것(모두 권한 0600, 폴더는 0700):
//!
//! | 파일 | 내용 |
//! |---|---|
//! | `<폴더>/trust/root.pub` | 뿌리 공개키 식별자(16진수) |
//! | `<폴더>/trust/policy.json` | 뿌리 키로 서명된 키 정책 |
//! | `<폴더>/signing.seed` | 위임 서명 키의 원시 32바이트 씨앗 |
//! | `<폴더>/root.seed` | 뿌리 키의 원시 32바이트 씨앗 |
//!
//! **이미 있는 키는 덮어쓰지 않는다.** 하나라도 있으면 아무것도 바꾸지 않고 멈춘다.
//! 키를 덮어쓰면 그 키로 서명한 모든 보안자료를 검증할 수 없게 된다.
//!
//! `root.seed`는 평소에 쓰지 않는다. 위임 키를 폐기하거나 새로 발급할 때만 필요하므로
//! 서버가 닿지 않는 곳에 따로 보관하는 것이 좋다.
use rhel_crypto::{self as crypto};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const DEFAULT_DAYS: u64 = 3650;

fn random_seed() -> std::io::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    Ok(seed)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let base = PathBuf::from(args.next().ok_or(
        "폴더를 지정하세요: cargo run -p rhel-server --example mktrust -- <폴더> [유효기간(일)]",
    )?);
    let days: u64 = match args.next() {
        Some(text) => text.parse().map_err(|_| "유효기간은 일 단위 정수입니다")?,
        None => DEFAULT_DAYS,
    };
    if days == 0 {
        return Err("유효기간은 1일 이상이어야 합니다".into());
    }
    let trust = base.join("trust");
    // 이미 있는 키를 덮어쓰면 그 키로 서명한 자료를 검증할 수 없게 된다. 먼저 전부 확인한다.
    let targets = [
        trust.join("root.pub"),
        trust.join("policy.json"),
        base.join("signing.seed"),
        base.join("root.seed"),
    ];
    if let Some(found) = targets.iter().find(|path| path.exists()) {
        return Err(format!(
            "이미 있습니다: {}. 아무것도 바꾸지 않았습니다. 새로 만들려면 기존 파일을 \
             다른 곳에 옮긴 뒤 다시 실행하세요.",
            found.display()
        )
        .into());
    }
    fs::create_dir_all(&trust)?;
    for dir in [&base, &trust] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let root_seed = random_seed()?;
    let root = crypto::SigningKey::from_bytes(&root_seed);
    let signer_seed = random_seed()?;
    let signer = crypto::SigningKey::from_bytes(&signer_seed);
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity: crypto::Validity {
            // 시계 차이로 갓 만든 정책이 거부되지 않게 조금 앞서 시작한다.
            created_at: now - 60,
            expires_at: now + days * 24 * 3600,
        },
        active: [(crypto::key_id(&signer), crypto::Role::Bundle)].into(),
        revoked: Default::default(),
    }
    .sign(&root)?;
    let key_id = |key: &crypto::SigningKey| -> Result<String, Box<dyn std::error::Error>> {
        Ok(serde_json::to_value(crypto::key_id(key))?
            .as_str()
            .ok_or("키 식별자를 문자열로 바꿀 수 없습니다")?
            .to_owned())
    };
    write_private(&trust.join("root.pub"), key_id(&root)?.as_bytes())?;
    write_private(&trust.join("policy.json"), &crypto::encode(&policy)?)?;
    write_private(&base.join("signing.seed"), &signer_seed)?;
    write_private(&base.join("root.seed"), &root_seed)?;
    println!("신뢰 저장소를 만들었습니다: {}", trust.display());
    println!("위임 서명 키 식별자: {}", key_id(&signer)?);
    println!("유효기간: {days}일");
    println!();
    println!("서버에 알려 주려면 RHEL_TRUST_DIR={} 로 실행하세요.", trust.display());
    println!("보안자료 서명: rhel-secdb export --db <db> --output <파일> \\");
    println!("    --signing-key {} --trust-dir {} --sequence <순번>",
             base.join("signing.seed").display(), trust.display());
    Ok(())
}

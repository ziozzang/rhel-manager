//! Reboot requirement and systemd service restart impact assessment for RHEL upgrades.
//!
//! Aligns with Red Hat's `dnf needs-restarting -r` reboot package policy
//! (`crates/rhel-proc/src/parse.rs::REBOOT_PACKAGES`) and maps enterprise RPMs to their
//! systemd units so operators can preview both host-scan and standalone ("what-if")
//! upgrade disruption before applying patches.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRestartHint {
    pub unit: String,
    pub source_packages: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartAssessment {
    pub reboot_required: bool,
    pub reboot_recommended: bool,
    /// `"system_reboot"` | `"reboot_recommended"` | `"service_restart"` | `"none"`
    pub restart_scope: String,
    pub reboot_reasons: Vec<String>,
    /// Reboot-triggering packages that only appear in the forward install closure
    /// (not in the direct upgrade target set).
    pub transitive_reboot_packages: Vec<String>,
    pub running_services: Vec<String>,
    pub inferred_services: Vec<ServiceRestartHint>,
    pub recommended_action: String,
}

/// Checks if a package requires a full system reboot when upgraded (Red Hat
/// `dnf needs-restarting -r` policy + kernel modules/GPU drivers).
pub fn reboot_trigger_reason(pkg: &str) -> Option<&'static str> {
    match pkg {
        "kernel"
        | "kernel-core"
        | "kernel-modules"
        | "kernel-modules-core"
        | "kernel-modules-extra"
        | "kernel-rt"
        | "kernel-rt-core"
        | "kernel-rt-modules"
        | "kernel-rt-modules-core" => Some("커널 교체 — 새 커널 적용을 위해 시스템 재부팅 필수"),
        "glibc" => Some("C 표준 라이브러리(PID 1 포함 전체 프로세스 링크) — RHEL 공식 재부팅 대상"),
        "systemd" | "systemd-udev" | "udev" => {
            Some("PID 1 / udev 초기화 계층 변경 — RHEL 공식 재부팅 대상")
        }
        "dbus" | "dbus-broker" | "dbus-daemon" => {
            Some("시스템 D-Bus IPC 브로커 변경 — RHEL 공식 재부팅 대상")
        }
        "linux-firmware" | "microcode_ctl" => {
            Some("커널 펌웨어/CPU 마이크로코드 갱신 — 시스템 재부팅 필수")
        }
        "dracut" => Some("초기 램디스크(initramfs) 변경 — 시스템 재부팅 권장/필수"),
        "nvidia-driver" | "nvidia-driver-cuda" | "nvidia-kmod-common" | "nvidia-open" => {
            Some("GPU 커널 드라이버 모듈 교체 — 커널 모듈 재로드를 위해 시스템 재부팅 필수")
        }
        _ if (pkg.starts_with("kmod-") && pkg != "kmod-libs")
            || pkg.starts_with("kernel-modules-") =>
        {
            Some("커널 모듈(kmod) 교체 — 시스템 재부팅 필수")
        }
        _ => None,
    }
}

/// Checks if a package is a core shared library loaded into PID 1 and most long-running
/// daemons (Red Hat advisories recommend restarting all linked services or rebooting).
pub fn core_library_reload_reason(pkg: &str) -> Option<&'static str> {
    match pkg {
        "openssl-libs" | "openssl-fips-provider" | "openssl-fips-provider-so" => Some(
            "핵심 TLS/암호화 공유 라이브러리 — 링크된 모든 서비스 재시작 또는 시스템 재부팅 권장",
        ),
        "systemd-libs" | "libudev" => {
            Some("systemd 공유 라이브러리 — 주요 시스템 데몬 재시작 또는 재부팅 권장")
        }
        "pam" | "krb5-libs" | "sssd-client" => {
            Some("인증(PAM/Kerberos) 공유 라이브러리 — SSH·인증 데몬 재시작 또는 재부팅 권장")
        }
        "nss" | "nspr" | "gnutls" | "libgcrypt" | "nettle" | "libxcrypt" => {
            Some("핵심 암호화 공유 라이브러리 — 연결된 네트워크·보안 서비스 재시작 권장")
        }
        "zlib" | "xz-libs" | "zstd" | "libzstd" | "libxml2" | "sqlite-libs" | "expat" => {
            Some("공용 런타임 라이브러리 — 사용 중인 상위 데몬 재시작 필요")
        }
        "ca-certificates" | "crypto-policies" | "p11-kit" | "p11-kit-trust" => {
            Some("시스템 신뢰 인증서/암호화 정책 변경 — TLS 사용 서비스 재시작 권장")
        }
        "glibc-common" => {
            Some("glibc 공용 런타임 구성 변경 — 실행 중인 주요 서비스 재시작 또는 재부팅 권장")
        }
        _ => None,
    }
}

/// Maps well-known RHEL / enterprise server packages to their primary systemd unit(s).
pub fn known_systemd_units(pkg: &str) -> &'static [&'static str] {
    match pkg {
        "docker-ce" | "docker-ce-rootless-extras" => &["docker.service"],
        "containerd.io" | "containerd" => &["containerd.service"],
        "kubelet" => &["kubelet.service"],
        "cri-o" => &["crio.service"],
        "podman" => &["podman.socket"],
        "nvidia-persistenced" => &["nvidia-persistenced.service"],
        "nvidia-fabric-manager" => &["nvidia-fabricmanager.service"],
        "datacenter-gpu-manager" | "datacenter-gpu-manager-4-core" => &["nvidia-dcgm.service"],
        "nvidia-container-toolkit" | "nvidia-container-toolkit-base" => {
            &["nvidia-cdi-refresh.service", "docker.service"]
        }
        "openssh-server" => &["sshd.service"],
        "httpd" | "httpd-core" | "mod_ssl" | "mod_http2" | "mod_proxy_html" => &["httpd.service"],
        "nginx" | "nginx-core" => &["nginx.service"],
        "php-fpm" => &["php-fpm.service"],
        "haproxy" => &["haproxy.service"],
        "tomcat" => &["tomcat.service"],
        "squid" => &["squid.service"],
        "varnish" => &["varnish.service"],
        "mariadb-server" => &["mariadb.service"],
        "mysql-server" => &["mysqld.service"],
        "postgresql-server" => &["postgresql.service"],
        "redis" => &["redis.service"],
        "valkey" => &["valkey.service"],
        "memcached" => &["memcached.service"],
        "rabbitmq-server" => &["rabbitmq-server.service"],
        "chrony" => &["chronyd.service"],
        "rsyslog" => &["rsyslog.service"],
        "firewalld" => &["firewalld.service"],
        "NetworkManager" => &["NetworkManager.service"],
        "audit" => &["auditd.service"],
        "cronie" => &["crond.service"],
        "postfix" => &["postfix.service"],
        "bind" => &["named.service"],
        "sssd" | "sssd-common" | "sssd-ad" | "sssd-ldap" | "sssd-krb5" => &["sssd.service"],
        "polkit" => &["polkit.service"],
        "tuned" => &["tuned.service"],
        "irqbalance" => &["irqbalance.service"],
        "cups" => &["cups.service"],
        "libvirt-daemon" | "libvirt-daemon-driver-qemu" => &["libvirtd.service"],
        "net-snmp" => &["snmpd.service"],
        "keepalived" => &["keepalived.service"],
        "nfs-utils" => &["nfs-server.service"],
        "samba" => &["smb.service"],
        "iscsi-initiator-utils" => &["iscsid.service"],
        "device-mapper-multipath" => &["multipathd.service"],
        "openldap-servers" => &["slapd.service"],
        _ => &[],
    }
}

/// Evaluates system reboot and systemd service restart requirements for an upgrade.
///
/// - `direct_upgrade_pkgs`: packages directly being upgraded (e.g. target packages in standalone
///   mode, or `target + required_upgrades` in host-scan mode where those deps actually upgrade).
/// - `blast_pkgs`: all packages impacted by the upgrade (`direct_upgrade_pkgs` + reverse dependents).
/// - `transitive_closure_pkgs`: optional forward dependency closure (used in standalone mode to
///   note packages like `glibc` that would trigger a reboot ONLY if upgraded alongside the target).
/// - `running_services`: confirmed running systemd units from a host scan (`scan.services`).
/// - `repo_pkg_units`: optional `(pkg_name -> Vec<unit_name>)` discovered dynamically from repo
///   metadata (`/etc/systemd/system/*.service*`).
pub fn assess_restart_impact(
    direct_upgrade_pkgs: &[String],
    blast_pkgs: &[String],
    transitive_closure_pkgs: &[String],
    running_services: &[String],
    repo_pkg_units: &BTreeMap<String, Vec<String>>,
) -> RestartAssessment {
    let direct_set: BTreeSet<&str> = direct_upgrade_pkgs.iter().map(String::as_str).collect();
    let mut reboot_required = false;
    let mut reboot_recommended = false;
    let mut reboot_reasons: Vec<String> = Vec::new();
    let mut seen_reason_pkgs: BTreeSet<String> = BTreeSet::new();

    // 1. Check direct upgrade packages for mandatory reboot or core shared-library reload.
    for pkg in direct_upgrade_pkgs {
        if let Some(reason) = reboot_trigger_reason(pkg) {
            reboot_required = true;
            reboot_recommended = true;
            if seen_reason_pkgs.insert(pkg.clone()) {
                reboot_reasons.push(format!("{pkg}: {reason}"));
            }
        } else if let Some(reason) = core_library_reload_reason(pkg) {
            reboot_recommended = true;
            if seen_reason_pkgs.insert(pkg.clone()) {
                reboot_reasons.push(format!("{pkg}: {reason}"));
            }
        }
    }

    // 2. Check if any reverse-dependent package hit by this upgrade is itself a reboot daemon
    //    (e.g. upgrading a library used directly by `systemd` or `dbus-broker`).
    for pkg in blast_pkgs {
        if direct_set.contains(pkg.as_str()) {
            continue;
        }
        if matches!(
            pkg.as_str(),
            "systemd" | "systemd-udev" | "dbus" | "dbus-broker" | "dbus-daemon"
        ) {
            reboot_recommended = true;
            if seen_reason_pkgs.insert(pkg.clone()) {
                reboot_reasons.push(format!(
                    "{pkg}: 상위 역의존 핵심 시스템 데몬(PID 1/D-Bus)에 영향 — 재부팅 권장"
                ));
            }
        }
    }

    // 3. Identify reboot-triggering packages that only exist in the transitive install closure
    //    (not being upgraded directly unless the operator upgrades all dependencies too).
    let mut transitive_reboot_set: BTreeSet<String> = BTreeSet::new();
    for pkg in transitive_closure_pkgs {
        if !direct_set.contains(pkg.as_str()) && reboot_trigger_reason(pkg).is_some() {
            transitive_reboot_set.insert(pkg.clone());
        }
    }
    let transitive_reboot_packages: Vec<String> = transitive_reboot_set.into_iter().collect();

    // 4. Infer affected systemd units from all blast packages (direct + reverse dependents)
    //    combining curated RHEL mappings + dynamic repo `/etc/systemd/system/*.service*` metadata.
    let mut unit_sources: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in blast_pkgs {
        for &unit in known_systemd_units(pkg) {
            unit_sources
                .entry(unit.to_string())
                .or_default()
                .insert(pkg.clone());
        }
        if let Some(extra_units) = repo_pkg_units.get(pkg) {
            for unit in extra_units {
                unit_sources
                    .entry(unit.clone())
                    .or_default()
                    .insert(pkg.clone());
            }
        }
    }

    let running_set: BTreeSet<String> = running_services.iter().cloned().collect();
    let inferred_services: Vec<ServiceRestartHint> = unit_sources
        .into_iter()
        .map(|(unit, pkgs)| {
            let source_packages: Vec<String> = pkgs.into_iter().collect();
            let direct_hit = source_packages
                .iter()
                .any(|p| direct_set.contains(p.as_str()));
            let reason = if direct_hit {
                format!(
                    "대상 패키지({}) 직접 업그레이드",
                    source_packages.join(", ")
                )
            } else {
                format!(
                    "역의존 패키지({})가 사용하는 서비스",
                    source_packages.join(", ")
                )
            };
            ServiceRestartHint {
                unit,
                source_packages,
                reason,
            }
        })
        .collect();

    let running_sorted: Vec<String> = running_set.iter().cloned().collect();

    let restart_scope = if reboot_required {
        "system_reboot"
    } else if reboot_recommended {
        "reboot_recommended"
    } else if !running_sorted.is_empty() || !inferred_services.is_empty() {
        "service_restart"
    } else {
        "none"
    }
    .to_string();

    let all_restart_units: Vec<String> = if !running_sorted.is_empty() {
        running_sorted.clone()
    } else {
        inferred_services.iter().map(|s| s.unit.clone()).collect()
    };

    let recommended_action = match restart_scope.as_str() {
        "system_reboot" => {
            "시스템 재부팅 필요 — 유지보수 창에서 패치 적용 후 재부팅하세요 (적용 후 `dnf needs-restarting -r`로 최종 확인)."
                .to_string()
        }
        "reboot_recommended" => {
            if all_restart_units.is_empty() {
                "핵심 공유 라이브러리 변경 — 연결된 모든 데몬 재시작 또는 시스템 재부팅을 권장합니다 (`dnf needs-restarting -s` / `-r` 확인)."
                    .to_string()
            } else {
                let sample: Vec<&str> = all_restart_units.iter().take(6).map(String::as_str).collect();
                let suffix = if all_restart_units.len() > 6 {
                    format!(" 외 {}개", all_restart_units.len() - 6)
                } else {
                    String::new()
                };
                format!(
                    "영향 서비스 재시작(`systemctl restart {}`{}) 또는 시스템 재부팅을 권장합니다.",
                    sample.join(" "),
                    suffix
                )
            }
        }
        "service_restart" => {
            let sample: Vec<&str> = all_restart_units.iter().take(6).map(String::as_str).collect();
            let suffix = if all_restart_units.len() > 6 {
                format!(" 외 {}개", all_restart_units.len() - 6)
            } else {
                String::new()
            };
            format!(
                "시스템 재부팅 불필요 — 영향 서비스 재시작 권장: `systemctl restart {}`{}",
                sample.join(" "),
                suffix
            )
        }
        _ => "시스템 재부팅 및 주요 서비스 재시작 불필요 (장기 실행 중인 자체 프로세스가 해당 패키지를 사용 중인 경우만 재시작 검토)."
            .to_string(),
    };

    RestartAssessment {
        reboot_required,
        reboot_recommended,
        restart_scope,
        reboot_reasons,
        transitive_reboot_packages,
        running_services: running_sorted,
        inferred_services,
        recommended_action,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_glibc_openssl_docker_and_leaf_perl_accurately() {
        let empty = BTreeMap::new();

        // 1. glibc -> mandatory system reboot
        let glibc = assess_restart_impact(
            &["glibc".into()],
            &["glibc".into(), "bash".into()],
            &[],
            &[],
            &empty,
        );
        assert!(glibc.reboot_required);
        assert_eq!(glibc.restart_scope, "system_reboot");

        // 2. openssl-libs -> reboot recommended + impacted services (httpd, sshd)
        let ossl = assess_restart_impact(
            &["openssl-libs".into()],
            &[
                "openssl-libs".into(),
                "httpd".into(),
                "openssh-server".into(),
            ],
            &[],
            &[],
            &empty,
        );
        assert!(!ossl.reboot_required);
        assert!(ossl.reboot_recommended);
        assert_eq!(ossl.restart_scope, "reboot_recommended");
        let units: Vec<&str> = ossl
            .inferred_services
            .iter()
            .map(|s| s.unit.as_str())
            .collect();
        assert!(units.contains(&"httpd.service"));
        assert!(units.contains(&"sshd.service"));

        // 3. docker-ce -> service restart only (no reboot)
        let docker = assess_restart_impact(
            &["docker-ce".into()],
            &["docker-ce".into()],
            &["docker-ce".into(), "glibc".into()],
            &[],
            &empty,
        );
        assert!(!docker.reboot_required);
        assert!(!docker.reboot_recommended);
        assert_eq!(docker.restart_scope, "service_restart");
        assert_eq!(docker.inferred_services[0].unit, "docker.service");
        assert_eq!(docker.transitive_reboot_packages, vec!["glibc".to_string()]);

        // 4. leaf perl package -> no reboot, no service restart, notes glibc only in transitive closure
        let perl = assess_restart_impact(
            &["perl-Math-BigInt-FastCalc".into()],
            &["perl-Math-BigInt-FastCalc".into(), "perl".into()],
            &["perl-Math-BigInt-FastCalc".into(), "glibc".into()],
            &[],
            &empty,
        );
        assert!(!perl.reboot_required);
        assert!(!perl.reboot_recommended);
        assert_eq!(perl.restart_scope, "none");
        assert_eq!(perl.transitive_reboot_packages, vec!["glibc".to_string()]);
    }
}

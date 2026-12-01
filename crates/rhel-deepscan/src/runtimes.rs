//! Runtime & Toolchain Environment Detector:
//! Discovers installed & pinned versions of **JDK, JRE, Java, Python (`pyenv`, `venv`, `conda`, `uv`),
//! Node.js, `npm` (`nvm`, `fnm`, `volta`, `.npmrc`), `pnpm`, `yarn`, PHP (`phpenv`, Remi SCL, `php.ini`,
//! binary signatures), Go, and Rust** by inspecting directory structures, config files, and binaries.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rhel_core::json;
use rhel_core::model::DetectedRuntime;

use crate::binfmt::find_subslice_positions;

/// Inspects a directory root (or multiple scan roots) to discover runtimes, version managers,
/// virtual environments, and configuration pins without executing untrusted user binaries.
pub fn inspect_directory_for_runtimes(dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let dir_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    // 1. Java JDK / JRE installation root (`release` file or `bin/java` + `lib/modules` / `jre/lib/rt.jar`)
    let release_file = dir.join("release");
    let java_bin = dir.join("bin/java");
    let java_exe = dir.join("bin/java.exe");
    if release_file.is_file() && (java_bin.is_file() || java_exe.is_file()) {
        if let Some(rt) = parse_java_home_dir(dir) {
            out.push(rt);
        }
    } else if (java_bin.is_file() || java_exe.is_file())
        && (dir.join("jre/lib/rt.jar").is_file()
            || dir.join("lib/rt.jar").is_file()
            || dir.join("lib/modules").is_file())
    {
        if let Some(rt) = parse_legacy_java_home_dir(dir) {
            out.push(rt);
        }
    }

    // 2. `pyenv` root directory (`.pyenv` or custom `PYENV_ROOT` containing `versions/`)
    if (dir_name == ".pyenv" || dir_name == "pyenv" || dir.join("libexec/pyenv").is_file())
        && dir.join("versions").is_dir()
    {
        scan_pyenv_root(dir, out);
    }

    // 3. Python virtual environment (`pyvenv.cfg`)
    let pyvenv_cfg = dir.join("pyvenv.cfg");
    if pyvenv_cfg.is_file() {
        if let Some(rt) = parse_pyvenv_cfg(&pyvenv_cfg, dir) {
            out.push(rt);
        }
    }

    // 4. Conda / Mamba environment (`conda-meta/python-*.json`)
    let conda_meta = dir.join("conda-meta");
    if conda_meta.is_dir() {
        if let Some(rt) = parse_conda_env(&conda_meta, dir) {
            out.push(rt);
        }
    }

    // 5. `nvm` root directory (`.nvm` containing `versions/node/`)
    if dir.join("versions/node").is_dir() {
        scan_nvm_root(dir, out);
    }

    // 6. `fnm` root directory (`node-versions/v*/installation`)
    if dir.join("node-versions").is_dir() {
        scan_fnm_root(dir, out);
    }

    // 7. `volta` root directory (`.volta/tools/image` or `.volta/tools/user/platform.json`)
    if dir.join("tools/image").is_dir() || dir.join("tools/user/platform.json").is_file() {
        scan_volta_root(dir, out);
    }

    // 8. Standalone Node.js prefix (`bin/node` + `lib/node_modules/npm/package.json`)
    if (dir.join("bin/node").is_file() || dir.join("node.exe").is_file())
        && !path_contains_manager_segment(dir)
    {
        scan_standalone_node_prefix(dir, "system-or-custom", true, "", out);
    }

    // 9. SDKMAN root (`.sdkman/candidates/java`)
    if dir.join("candidates/java").is_dir() {
        scan_sdkman_java(&dir.join("candidates/java"), out);
    }

    // 10. `phpenv` root (`.phpenv/versions`) or RHEL Remi SCL (`/opt/remi/php*`)
    if (dir_name == ".phpenv" || dir_name == "phpenv") && dir.join("versions").is_dir() {
        scan_phpenv_root(dir, out);
    }
    if dir_name.starts_with("php") && dir.join("root/usr/bin/php").is_file() {
        if let Some(rt) = parse_remi_php_root(dir) {
            out.push(rt);
        }
    }

    // 11. Go `GOROOT` (`VERSION` starting with `go1.` + `bin/` or `src/`)
    if dir.join("VERSION").is_file() && (dir.join("bin/go").is_file() || dir.join("bin").is_dir() || dir.join("src").is_dir()) {
        if let Ok(vtxt) = fs::read_to_string(dir.join("VERSION")) {
            let first = vtxt.lines().next().unwrap_or("").trim();
            if let Some(ver) = first.strip_prefix("go").filter(|v| v.starts_with("1.") || v.starts_with("2.")) {
                out.push(DetectedRuntime {
                    runtime_type: "go".to_string(),
                    version: ver.to_string(),
                    vendor: "Google Go".to_string(),
                    manager: "goroot".to_string(),
                    install_path: dir.to_string_lossy().to_string(),
                    binary_path: dir.join("bin/go").to_string_lossy().to_string(),
                    config_source: dir.join("VERSION").to_string_lossy().to_string(),
                    active: true,
                    details: BTreeMap::new(),
                });
            }
        }
    }

    // 12. Project-level version pin & config files (`.python-version`, `.nvmrc`, `.node-version`,
    //     `.java-version`, `.sdkmanrc`, `.php-version`, `.tool-versions`, `rust-toolchain.toml`, `package.json`, `.npmrc`)
    inspect_project_config_pins(dir, out);
}

fn path_contains_manager_segment(dir: &Path) -> bool {
    let s = dir.to_string_lossy();
    s.contains("/versions/node/")
        || s.contains("/node-versions/")
        || s.contains("/tools/image/node/")
}

fn parse_java_home_dir(dir: &Path) -> Option<DetectedRuntime> {
    let release_path = dir.join("release");
    let raw = fs::read_to_string(&release_path).ok()?;
    let mut kv = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let version = kv
        .get("JAVA_VERSION")
        .or_else(|| kv.get("JAVA_RUNTIME_VERSION"))?
        .clone();
    if version.is_empty() {
        return None;
    }

    let has_javac = dir.join("bin/javac").is_file()
        || dir.join("bin/javac.exe").is_file()
        || dir.join("jmods").is_dir();
    let runtime_type = if has_javac { "jdk" } else { "jre" }.to_string();
    let vendor = kv
        .get("IMPLEMENTOR")
        .or_else(|| kv.get("VENDOR"))
        .cloned()
        .unwrap_or_else(|| "OpenJDK".to_string());

    let s = dir.to_string_lossy();
    let manager = if s.contains(".sdkman") {
        "sdkman"
    } else if s.contains(".jabba") {
        "jabba"
    } else if s.contains(".asdf") {
        "asdf"
    } else if s.starts_with("/usr/lib/jvm") || s.starts_with("/Library/Java") {
        "system"
    } else {
        "custom"
    }
    .to_string();

    let mut details = BTreeMap::new();
    for k in ["IMPLEMENTOR_VERSION", "JVM_VARIANT", "OS_ARCH", "IMAGE_TYPE"] {
        if let Some(v) = kv.get(k) {
            details.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    details.insert("has_javac".to_string(), has_javac.to_string());

    let bin = if dir.join("bin/java").is_file() {
        dir.join("bin/java")
    } else {
        dir.join("bin/java.exe")
    };

    Some(DetectedRuntime {
        runtime_type,
        version,
        vendor,
        manager,
        install_path: dir.to_string_lossy().to_string(),
        binary_path: bin.to_string_lossy().to_string(),
        config_source: release_path.to_string_lossy().to_string(),
        active: false,
        details,
    })
}

fn parse_legacy_java_home_dir(dir: &Path) -> Option<DetectedRuntime> {
    let dname = dir.file_name()?.to_str()?;
    let ver = extract_version_from_dir_label(dname)?;
    let has_javac = dir.join("bin/javac").is_file() || dir.join("bin/javac.exe").is_file();
    Some(DetectedRuntime {
        runtime_type: if has_javac { "jdk" } else { "jre" }.to_string(),
        version: ver,
        vendor: "Java".to_string(),
        manager: "system".to_string(),
        install_path: dir.to_string_lossy().to_string(),
        binary_path: dir.join("bin/java").to_string_lossy().to_string(),
        config_source: dir.to_string_lossy().to_string(),
        active: false,
        details: BTreeMap::new(),
    })
}

fn scan_sdkman_java(java_cand_dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let current_target = fs::read_link(java_cand_dir.join("current"))
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()));
    let Ok(entries) = fs::read_dir(java_cand_dir) else {
        return;
    };
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if fname == "current" || fname.starts_with('.') {
            continue;
        }
        let p = e.path();
        if p.is_dir() {
            if let Some(mut rt) = parse_java_home_dir(&p).or_else(|| parse_legacy_java_home_dir(&p)) {
                rt.manager = "sdkman".to_string();
                rt.active = current_target.as_deref() == Some(fname.as_str());
                out.push(rt);
            }
        }
    }
}

fn scan_pyenv_root(pyenv_dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let global_file = pyenv_dir.join("version");
    let active_versions: BTreeSet<String> = fs::read_to_string(&global_file)
        .ok()
        .map(|s| {
            s.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let versions_dir = pyenv_dir.join("versions");
    let Ok(entries) = fs::read_dir(&versions_dir) else {
        return;
    };

    for e in entries.flatten() {
        let p = e.path();
        let ver_name = e.file_name().to_string_lossy().to_string();
        if !p.is_dir() || ver_name.starts_with('.') {
            continue;
        }
        // Skip symlinks pointing to virtualenvs if `envs/` will also be visited, or inspect `pyvenv.cfg`
        if p.join("pyvenv.cfg").is_file() {
            if let Some(mut vrt) = parse_pyvenv_cfg(&p.join("pyvenv.cfg"), &p) {
                vrt.manager = "pyenv-virtualenv".to_string();
                vrt.active = active_versions.contains(&ver_name);
                out.push(vrt);
            }
            continue;
        }

        let py_bin = if p.join("bin/python3").is_file() {
            p.join("bin/python3")
        } else {
            p.join("bin/python")
        };

        let mut details = BTreeMap::new();
        details.insert("pyenv_root".to_string(), pyenv_dir.to_string_lossy().to_string());
        if let Some(pip_ver) = find_pip_version_in_prefix(&p) {
            details.insert("pip_version".to_string(), pip_ver);
        }

        let (vendor, clean_ver) = if let Some(rest) = ver_name.strip_prefix("pypy") {
            ("PyPy".to_string(), rest.trim_start_matches('-').to_string())
        } else if let Some(rest) = ver_name.strip_prefix("miniforge3-") {
            ("Miniforge".to_string(), rest.to_string())
        } else {
            ("CPython".to_string(), ver_name.clone())
        };

        out.push(DetectedRuntime {
            runtime_type: "python".to_string(),
            version: clean_ver,
            vendor,
            manager: "pyenv".to_string(),
            install_path: p.to_string_lossy().to_string(),
            binary_path: py_bin.to_string_lossy().to_string(),
            config_source: if global_file.is_file() {
                global_file.to_string_lossy().to_string()
            } else {
                versions_dir.to_string_lossy().to_string()
            },
            active: active_versions.contains(&ver_name),
            details,
        });
    }
}

fn find_pip_version_in_prefix(prefix: &Path) -> Option<String> {
    let lib_dir = prefix.join("lib");
    let entries = fs::read_dir(lib_dir).ok()?;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with("python") {
            let sp = e.path().join("site-packages");
            if let Ok(sp_entries) = fs::read_dir(&sp) {
                for se in sp_entries.flatten() {
                    let sname = se.file_name().to_string_lossy().to_string();
                    if let Some(mid) = sname
                        .strip_prefix("pip-")
                        .and_then(|s| s.strip_suffix(".dist-info"))
                    {
                        return Some(mid.to_string());
                    }
                }
            }
        }
    }
    None
}

fn parse_pyvenv_cfg(cfg_path: &Path, venv_dir: &Path) -> Option<DetectedRuntime> {
    let raw = fs::read_to_string(cfg_path).ok()?;
    let mut kv = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let ver_raw = kv
        .get("version")
        .or_else(|| kv.get("version_info"))
        .cloned()
        .or_else(|| {
            kv.get("home")
                .and_then(|h| extract_version_from_dir_label(h))
        })?;

    // Normalize `3.11.6.final.0` -> `3.11.6`
    let version = ver_raw
        .split(".final")
        .next()
        .unwrap_or(&ver_raw)
        .to_string();

    let manager = if kv.contains_key("uv") {
        "uv-venv"
    } else {
        "venv"
    }
    .to_string();

    let mut details = BTreeMap::new();
    if let Some(h) = kv.get("home") {
        details.insert("base_home".to_string(), h.clone());
    }
    if let Some(uv) = kv.get("uv") {
        details.insert("uv_version".to_string(), uv.clone());
    }
    if let Some(pip_v) = find_pip_version_in_prefix(venv_dir) {
        details.insert("pip_version".to_string(), pip_v);
    }

    let py_bin = if venv_dir.join("bin/python3").is_file() {
        venv_dir.join("bin/python3")
    } else if venv_dir.join("bin/python").is_file() {
        venv_dir.join("bin/python")
    } else {
        venv_dir.join("Scripts/python.exe")
    };

    Some(DetectedRuntime {
        runtime_type: "python".to_string(),
        version,
        vendor: "CPython".to_string(),
        manager,
        install_path: venv_dir.to_string_lossy().to_string(),
        binary_path: py_bin.to_string_lossy().to_string(),
        config_source: cfg_path.to_string_lossy().to_string(),
        active: true,
        details,
    })
}

fn parse_conda_env(conda_meta: &Path, env_dir: &Path) -> Option<DetectedRuntime> {
    let entries = fs::read_dir(conda_meta).ok()?;
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if fname.starts_with("python-") && fname.ends_with(".json") {
            let raw = fs::read_to_string(e.path()).ok()?;
            let val = json::parse(&raw).ok()?;
            if val.get_str("name") == "python" {
                let ver = val.get_str("version");
                if !ver.is_empty() {
                    return Some(DetectedRuntime {
                        runtime_type: "python".to_string(),
                        version: ver,
                        vendor: "Conda".to_string(),
                        manager: "conda".to_string(),
                        install_path: env_dir.to_string_lossy().to_string(),
                        binary_path: env_dir.join("bin/python").to_string_lossy().to_string(),
                        config_source: e.path().to_string_lossy().to_string(),
                        active: true,
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }
    None
}

fn scan_nvm_root(nvm_dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let default_target = resolve_nvm_alias(&nvm_dir.join("alias"), "default", 0);
    let versions_dir = nvm_dir.join("versions/node");
    let Ok(entries) = fs::read_dir(&versions_dir) else {
        return;
    };
    let cfg_src = if nvm_dir.join("alias/default").is_file() {
        nvm_dir.join("alias/default").to_string_lossy().to_string()
    } else {
        versions_dir.to_string_lossy().to_string()
    };

    for e in entries.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let dname = e.file_name().to_string_lossy().to_string();
        let clean_ver = dname.trim_start_matches('v').to_string();
        if clean_ver.is_empty() || !clean_ver.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        let is_active = default_target
            .as_deref()
            .map(|dt| {
                let dt_clean = dt.trim_start_matches('v');
                clean_ver == dt_clean || clean_ver.starts_with(&format!("{}.", dt_clean))
            })
            .unwrap_or(false);
        scan_standalone_node_prefix(&p, "nvm", is_active, &cfg_src, out);
    }
}

fn resolve_nvm_alias(alias_dir: &Path, name: &str, depth: usize) -> Option<String> {
    if depth > 5 {
        return None;
    }
    let rel_path = name.replace('/', std::path::MAIN_SEPARATOR_STR);
    let p = alias_dir.join(rel_path);
    let target = fs::read_to_string(p).ok()?.lines().next()?.trim().to_string();
    if target.is_empty() {
        return None;
    }
    if target.starts_with('v') || target.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        Some(target)
    } else {
        let normalized = target.trim_end_matches("/*");
        resolve_nvm_alias(alias_dir, normalized, depth + 1)
    }
}

fn scan_fnm_root(fnm_dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let default_ver = fs::read_link(fnm_dir.join("aliases/default"))
        .ok()
        .and_then(|p| {
            p.to_string_lossy()
                .split('/')
                .find(|seg| seg.starts_with('v') && seg.len() > 2)
                .map(|s| s.trim_start_matches('v').to_string())
        });
    let nv_dir = fnm_dir.join("node-versions");
    let Ok(entries) = fs::read_dir(&nv_dir) else {
        return;
    };
    for e in entries.flatten() {
        let dname = e.file_name().to_string_lossy().to_string();
        let clean = dname.trim_start_matches('v');
        let inst = e.path().join("installation");
        let prefix = if inst.is_dir() { inst } else { e.path() };
        let active = default_ver.as_deref() == Some(clean);
        scan_standalone_node_prefix(
            &prefix,
            "fnm",
            active,
            &nv_dir.to_string_lossy(),
            out,
        );
    }
}

fn scan_volta_root(volta_dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let platform_path = volta_dir.join("tools/user/platform.json");
    let (def_node, def_npm, def_yarn) = fs::read_to_string(&platform_path)
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .map(|v| {
            let n = v.get("node").map(|x| x.get_str("runtime")).unwrap_or_default();
            let npm = v.get("node").map(|x| x.get_str("npm")).unwrap_or_default();
            let y = v.get("yarn").and_then(|x| x.as_str()).unwrap_or("").to_string();
            (n, npm, y)
        })
        .unwrap_or_default();

    let cfg_src = if platform_path.is_file() {
        platform_path.to_string_lossy().to_string()
    } else {
        volta_dir.to_string_lossy().to_string()
    };

    for (tool_dir, rt_type, def_v) in [
        ("node", "nodejs", def_node.as_str()),
        ("npm", "npm", def_npm.as_str()),
        ("yarn", "yarn", def_yarn.as_str()),
        ("pnpm", "pnpm", ""),
    ] {
        let mut found_def = false;
        let img_dir = volta_dir.join("tools/image").join(tool_dir);
        if let Ok(entries) = fs::read_dir(&img_dir) {
            for e in entries.flatten() {
                let ver = e.file_name().to_string_lossy().trim_start_matches('v').to_string();
                if ver.is_empty() || !e.path().is_dir() {
                    continue;
                }
                if ver == def_v {
                    found_def = true;
                }
                if tool_dir == "node" {
                    scan_standalone_node_prefix(&e.path(), "volta", ver == def_v, &cfg_src, out);
                } else {
                    out.push(DetectedRuntime {
                        runtime_type: rt_type.to_string(),
                        version: ver.clone(),
                        vendor: "Volta".to_string(),
                        manager: "volta".to_string(),
                        install_path: e.path().to_string_lossy().to_string(),
                        binary_path: e.path().join("bin").join(tool_dir).to_string_lossy().to_string(),
                        config_source: cfg_src.clone(),
                        active: ver == def_v,
                        details: BTreeMap::new(),
                    });
                }
            }
        }
        if !def_v.is_empty() && !found_def {
            out.push(DetectedRuntime {
                runtime_type: rt_type.to_string(),
                version: def_v.trim_start_matches('v').to_string(),
                vendor: "Volta".to_string(),
                manager: "volta".to_string(),
                install_path: volta_dir.to_string_lossy().to_string(),
                binary_path: volta_dir.join("bin").join(tool_dir).to_string_lossy().to_string(),
                config_source: cfg_src.clone(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }
}

fn scan_standalone_node_prefix(
    prefix: &Path,
    manager: &str,
    active: bool,
    cfg_src: &str,
    out: &mut Vec<DetectedRuntime>,
) {
    let node_bin = if prefix.join("bin/node").is_file() {
        prefix.join("bin/node")
    } else if prefix.join("node.exe").is_file() {
        prefix.join("node.exe")
    } else {
        prefix.join("bin/node")
    };

    let node_ver = extract_version_from_path_ancestors(prefix)
        .or_else(|| extract_node_ver_from_binary(&node_bin))
        .unwrap_or_default();

    let npm_pkg_json = [
        prefix.join("lib/node_modules/npm/package.json"),
        prefix.join("node_modules/npm/package.json"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let npm_ver = npm_pkg_json
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| json::parse(&s).ok())
        .map(|v| v.get_str("version"))
        .unwrap_or_default();

    if !node_ver.is_empty() {
        let mut details = BTreeMap::new();
        if !npm_ver.is_empty() {
            details.insert("bundled_npm_version".to_string(), npm_ver.clone());
        }
        out.push(DetectedRuntime {
            runtime_type: "nodejs".to_string(),
            version: node_ver.clone(),
            vendor: "Node.js".to_string(),
            manager: manager.to_string(),
            install_path: prefix.to_string_lossy().to_string(),
            binary_path: node_bin.to_string_lossy().to_string(),
            config_source: if cfg_src.is_empty() {
                prefix.to_string_lossy().to_string()
            } else {
                cfg_src.to_string()
            },
            active,
            details,
        });
    }

    if !npm_ver.is_empty() {
        let mut npm_det = BTreeMap::new();
        if !node_ver.is_empty() {
            npm_det.insert("paired_nodejs_version".to_string(), node_ver);
        }
        let npm_bin = if prefix.join("bin/npm").exists() {
            prefix.join("bin/npm")
        } else {
            prefix.join("npm.cmd")
        };
        out.push(DetectedRuntime {
            runtime_type: "npm".to_string(),
            version: npm_ver,
            vendor: "npm".to_string(),
            manager: manager.to_string(),
            install_path: prefix.join("lib/node_modules/npm").to_string_lossy().to_string(),
            binary_path: npm_bin.to_string_lossy().to_string(),
            config_source: npm_pkg_json
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            active,
            details: npm_det,
        });
    }

    // Also inspect globally installed `pnpm` or `yarn` under `lib/node_modules/`
    for tool in ["pnpm", "yarn"] {
        let tp = prefix.join("lib/node_modules").join(tool).join("package.json");
        if let Ok(raw) = fs::read_to_string(&tp) {
            if let Ok(val) = json::parse(&raw) {
                let tv = val.get_str("version");
                if !tv.is_empty() {
                    out.push(DetectedRuntime {
                        runtime_type: tool.to_string(),
                        version: tv,
                        vendor: tool.to_string(),
                        manager: manager.to_string(),
                        install_path: prefix.join("lib/node_modules").join(tool).to_string_lossy().to_string(),
                        binary_path: prefix.join("bin").join(tool).to_string_lossy().to_string(),
                        config_source: tp.to_string_lossy().to_string(),
                        active,
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }
}

fn scan_phpenv_root(phpenv_dir: &Path, out: &mut Vec<DetectedRuntime>) {
    let active_v = fs::read_to_string(phpenv_dir.join("version"))
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()));
    let versions_dir = phpenv_dir.join("versions");
    let Ok(entries) = fs::read_dir(&versions_dir) else {
        return;
    };
    for e in entries.flatten() {
        let ver = e.file_name().to_string_lossy().to_string();
        if !e.path().is_dir() || ver.starts_with('.') {
            continue;
        }
        out.push(DetectedRuntime {
            runtime_type: "php".to_string(),
            version: ver.clone(),
            vendor: "PHP".to_string(),
            manager: "phpenv".to_string(),
            install_path: e.path().to_string_lossy().to_string(),
            binary_path: e.path().join("bin/php").to_string_lossy().to_string(),
            config_source: phpenv_dir.join("version").to_string_lossy().to_string(),
            active: active_v.as_deref() == Some(ver.as_str()),
            details: BTreeMap::new(),
        });
    }
}

fn parse_remi_php_root(dir: &Path) -> Option<DetectedRuntime> {
    let php_bin = dir.join("root/usr/bin/php");
    let ver = extract_php_version_from_binary_file(&php_bin).or_else(|| {
        let dname = dir.file_name()?.to_str()?;
        let digits = dname.strip_prefix("php")?;
        if digits.len() == 2 && digits.chars().all(|c| c.is_ascii_digit()) {
            Some(format!("{}.{}", &digits[0..1], &digits[1..2]))
        } else {
            None
        }
    })?;
    let mut details = BTreeMap::new();
    let ini = PathBuf::from(format!(
        "/etc/opt/remi/{}/php.ini",
        dir.file_name().unwrap_or_default().to_string_lossy()
    ));
    if ini.is_file() {
        details.insert("php_ini".to_string(), ini.to_string_lossy().to_string());
    }
    Some(DetectedRuntime {
        runtime_type: "php".to_string(),
        version: ver,
        vendor: "Remi SCL".to_string(),
        manager: "remi".to_string(),
        install_path: dir.to_string_lossy().to_string(),
        binary_path: php_bin.to_string_lossy().to_string(),
        config_source: dir.to_string_lossy().to_string(),
        active: true,
        details,
    })
}

/// Extracts PHP version (`8.2.13`, `8.1.27`, etc.) statically from a `php` / `php-fpm` binary!
pub fn extract_php_version_from_binary_bytes(raw: &[u8]) -> Option<String> {
    for marker in [&b"X-Powered-By: PHP/"[..], &b"PHP/"[..]] {
        for pos in find_subslice_positions(raw, marker) {
            let after = &raw[pos + marker.len()..raw.len().min(pos + marker.len() + 20)];
            let end = after
                .iter()
                .position(|&b| !(b.is_ascii_digit() || b == b'.' || b == b'-' || b.is_ascii_alphabetic()))
                .unwrap_or(after.len());
            if let Ok(tok) = std::str::from_utf8(&after[..end]) {
                let core = tok.split('-').next().unwrap_or(tok);
                let mut segs = core.split('.');
                if let (Some(a), Some(b), Some(c)) = (segs.next(), segs.next(), segs.next()) {
                    if segs.next().is_none()
                        && matches!(a, "5" | "7" | "8" | "9")
                        && !b.is_empty()
                        && !c.is_empty()
                        && b.bytes().all(|x| x.is_ascii_digit())
                        && c.bytes().all(|x| x.is_ascii_digit())
                    {
                        return Some(core.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_php_version_from_binary_file(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    extract_php_version_from_binary_bytes(&raw)
}

fn extract_node_ver_from_binary(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    for pos in find_subslice_positions(&raw, b"Node.js v") {
        let after = &raw[pos + 9..raw.len().min(pos + 29)];
        let end = after
            .iter()
            .position(|&b| !(b.is_ascii_digit() || b == b'.'))
            .unwrap_or(after.len());
        if let Ok(v) = std::str::from_utf8(&after[..end]) {
            if v.split('.').count() == 3 {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn inspect_project_config_pins(dir: &Path, out: &mut Vec<DetectedRuntime>) {
    // `.python-version` (pyenv local pin)
    let py_ver_file = dir.join(".python-version");
    if let Ok(txt) = fs::read_to_string(&py_ver_file) {
        for line in txt.lines() {
            let v = line.split('#').next().unwrap_or("").trim();
            if !v.is_empty() && v != "system" {
                out.push(DetectedRuntime {
                    runtime_type: "python".to_string(),
                    version: v.to_string(),
                    vendor: "pyenv-pin".to_string(),
                    manager: "pyenv".to_string(),
                    install_path: dir.to_string_lossy().to_string(),
                    binary_path: String::new(),
                    config_source: py_ver_file.to_string_lossy().to_string(),
                    active: true,
                    details: BTreeMap::new(),
                });
            }
        }
    }

    // `.nvmrc` or `.node-version`
    for fname in [".nvmrc", ".node-version"] {
        let p = dir.join(fname);
        if let Ok(txt) = fs::read_to_string(&p) {
            if let Some(first) = txt.lines().map(|l| l.trim()).find(|l| !l.is_empty() && !l.starts_with('#')) {
                let clean = first.trim_start_matches('v').to_string();
                if !clean.is_empty() {
                    out.push(DetectedRuntime {
                        runtime_type: "nodejs".to_string(),
                        version: clean,
                        vendor: "node-pin".to_string(),
                        manager: if fname == ".nvmrc" { "nvm" } else { "node-version" }.to_string(),
                        install_path: dir.to_string_lossy().to_string(),
                        binary_path: String::new(),
                        config_source: p.to_string_lossy().to_string(),
                        active: true,
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    // `.java-version` & `.sdkmanrc`
    let jv = dir.join(".java-version");
    if let Ok(txt) = fs::read_to_string(&jv) {
        if let Some(first) = txt.lines().map(|l| l.trim()).find(|l| !l.is_empty() && !l.starts_with('#')) {
            out.push(DetectedRuntime {
                runtime_type: "jdk".to_string(),
                version: first.to_string(),
                vendor: "java-pin".to_string(),
                manager: "jenv".to_string(),
                install_path: dir.to_string_lossy().to_string(),
                binary_path: String::new(),
                config_source: jv.to_string_lossy().to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }
    let sdkrc = dir.join(".sdkmanrc");
    if let Ok(txt) = fs::read_to_string(&sdkrc) {
        for line in txt.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if let Some(v) = l.strip_prefix("java=") {
                let ver_clean = v.split('-').next().unwrap_or(v).trim().to_string();
                let mut det = BTreeMap::new();
                det.insert("sdkman_identifier".to_string(), v.trim().to_string());
                out.push(DetectedRuntime {
                    runtime_type: "jdk".to_string(),
                    version: ver_clean,
                    vendor: v.split('-').nth(1).unwrap_or("sdkman").to_string(),
                    manager: "sdkman".to_string(),
                    install_path: dir.to_string_lossy().to_string(),
                    binary_path: String::new(),
                    config_source: sdkrc.to_string_lossy().to_string(),
                    active: true,
                    details: det,
                });
            }
        }
    }

    // `.php-version` & `php.ini`
    let phpv = dir.join(".php-version");
    if let Ok(txt) = fs::read_to_string(&phpv) {
        if let Some(first) = txt.lines().map(|l| l.trim()).find(|l| !l.is_empty() && !l.starts_with('#')) {
            out.push(DetectedRuntime {
                runtime_type: "php".to_string(),
                version: first.to_string(),
                vendor: "phpenv-pin".to_string(),
                manager: "phpenv".to_string(),
                install_path: dir.to_string_lossy().to_string(),
                binary_path: String::new(),
                config_source: phpv.to_string_lossy().to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }
    let php_ini = dir.join("php.ini");
    if php_ini.is_file() {
        // Check if parent path encodes PHP version like `/etc/php/8.2/cli/php.ini`
        if let Some(v) = extract_version_from_path_ancestors(dir) {
            out.push(DetectedRuntime {
                runtime_type: "php".to_string(),
                version: v,
                vendor: "PHP".to_string(),
                manager: "php-ini".to_string(),
                install_path: dir.to_string_lossy().to_string(),
                binary_path: String::new(),
                config_source: php_ini.to_string_lossy().to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }

    // `.tool-versions` (`asdf` / `mise`)
    let tv = dir.join(".tool-versions");
    if let Ok(txt) = fs::read_to_string(&tv) {
        for line in txt.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            let mut parts = l.split_whitespace();
            let (Some(tool), Some(ver)) = (parts.next(), parts.next()) else {
                continue;
            };
            let rt_type = match tool {
                "nodejs" | "node" => "nodejs",
                "python" => "python",
                "java" => "jdk",
                "php" => "php",
                "golang" | "go" => "go",
                "rust" => "rust",
                "pnpm" => "pnpm",
                "yarn" => "yarn",
                _ => continue,
            };
            let clean_v = if rt_type == "jdk" {
                // e.g. `temurin-21.0.2+13.0.LTS` -> `21.0.2`
                ver.rsplit('-').next().unwrap_or(ver).split('+').next().unwrap_or(ver)
            } else {
                ver.trim_start_matches('v')
            };
            out.push(DetectedRuntime {
                runtime_type: rt_type.to_string(),
                version: clean_v.to_string(),
                vendor: "asdf/mise".to_string(),
                manager: "asdf".to_string(),
                install_path: dir.to_string_lossy().to_string(),
                binary_path: String::new(),
                config_source: tv.to_string_lossy().to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }

    // `package.json` (`packageManager`, `volta`, `engines`) + `.npmrc` settings
    let pkg_json = dir.join("package.json");
    if !dir.to_string_lossy().contains("node_modules") && pkg_json.is_file() {
        let mut npmrc_details = BTreeMap::new();
        let npmrc_path = dir.join(".npmrc");
        if let Ok(nrc) = fs::read_to_string(&npmrc_path) {
            for line in nrc.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                if let Some((k, v)) = l.split_once('=') {
                    let key = k.trim();
                    if matches!(key, "registry" | "prefix" | "strict-ssl" | "engine-strict") {
                        // Never record authTokens!
                        npmrc_details.insert(format!("npmrc.{}", key), v.trim().to_string());
                    }
                }
            }
        }

        if let Ok(raw) = fs::read_to_string(&pkg_json) {
            if let Ok(val) = json::parse(&raw) {
                // Corepack `"packageManager": "npm@10.5.0"` or `"pnpm@9.1.2+sha256..."`
                let pm = val.get_str("packageManager");
                if let Some((pm_name, pm_rest)) = pm.split_once('@') {
                    if matches!(pm_name, "npm" | "pnpm" | "yarn") {
                        let ver = pm_rest.split('+').next().unwrap_or(pm_rest).to_string();
                        out.push(DetectedRuntime {
                            runtime_type: pm_name.to_string(),
                            version: ver,
                            vendor: "Corepack".to_string(),
                            manager: "corepack".to_string(),
                            install_path: dir.to_string_lossy().to_string(),
                            binary_path: String::new(),
                            config_source: pkg_json.to_string_lossy().to_string(),
                            active: true,
                            details: npmrc_details.clone(),
                        });
                    }
                }
                // Volta pins inside `package.json` (`"volta": {"node": "20.11.0", "npm": "10.2.4"}`)
                if let Some(volta_obj) = val.get("volta") {
                    for (k, rt_t) in [("node", "nodejs"), ("npm", "npm"), ("yarn", "yarn"), ("pnpm", "pnpm")] {
                        let vv = volta_obj.get_str(k);
                        if !vv.is_empty() {
                            out.push(DetectedRuntime {
                                runtime_type: rt_t.to_string(),
                                version: vv,
                                vendor: "Volta".to_string(),
                                manager: "volta-pin".to_string(),
                                install_path: dir.to_string_lossy().to_string(),
                                binary_path: String::new(),
                                config_source: pkg_json.to_string_lossy().to_string(),
                                active: true,
                                details: npmrc_details.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    // `composer.json` platform PHP pin (`config.platform.php`)
    let comp_json = dir.join("composer.json");
    if !dir.to_string_lossy().contains("vendor/") && comp_json.is_file() {
        if let Ok(raw) = fs::read_to_string(&comp_json) {
            if let Ok(val) = json::parse(&raw) {
                let plat_php = val
                    .get("config")
                    .and_then(|c| c.get("platform"))
                    .map(|p| p.get_str("php"))
                    .unwrap_or_default();
                if !plat_php.is_empty() {
                    out.push(DetectedRuntime {
                        runtime_type: "php".to_string(),
                        version: plat_php,
                        vendor: "Composer Platform".to_string(),
                        manager: "composer".to_string(),
                        install_path: dir.to_string_lossy().to_string(),
                        binary_path: String::new(),
                        config_source: comp_json.to_string_lossy().to_string(),
                        active: true,
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    // `rust-toolchain.toml` / `rust-toolchain`
    for rf in ["rust-toolchain.toml", "rust-toolchain"] {
        let p = dir.join(rf);
        if let Ok(txt) = fs::read_to_string(&p) {
            let chan = if rf.ends_with(".toml") {
                txt.lines()
                    .find_map(|l| l.trim().strip_prefix("channel ="))
                    .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            } else {
                txt.lines().next().map(|s| s.trim().to_string())
            };
            if let Some(ch) = chan.filter(|s| !s.is_empty()) {
                out.push(DetectedRuntime {
                    runtime_type: "rust".to_string(),
                    version: ch,
                    vendor: "rustup".to_string(),
                    manager: "rust-toolchain".to_string(),
                    install_path: dir.to_string_lossy().to_string(),
                    binary_path: String::new(),
                    config_source: p.to_string_lossy().to_string(),
                    active: true,
                    details: BTreeMap::new(),
                });
            }
        }
    }
}

/// Inspects an individual executable binary file (`php`, `python3.11`, `node`) for static runtime version signatures.
pub fn inspect_binary_for_runtime(path: &Path, raw: &[u8], out: &mut Vec<DetectedRuntime>) {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname == "php" || fname.starts_with("php-fpm") || fname.starts_with("php8") || fname.starts_with("php7") {
        if let Some(ver) = extract_php_version_from_binary_bytes(raw) {
            out.push(DetectedRuntime {
                runtime_type: "php".to_string(),
                version: ver,
                vendor: "PHP".to_string(),
                manager: "binary".to_string(),
                install_path: path.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
                binary_path: path.to_string_lossy().to_string(),
                config_source: path.to_string_lossy().to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }
}

/// Optional live command probe (`java`, `javac`, `python3`, `node`, `npm`, `php`, `go`, `rustc`) on a live host.
pub fn probe_live_host_runtimes(out: &mut Vec<DetectedRuntime>) {
    // Java / JDK
    if let Some((out_txt, bin_path)) = run_version_probe("java", &["-version"]) {
        if let Some(ver) = extract_quoted_or_first_ver(&out_txt) {
            let has_javac = run_version_probe("javac", &["-version"]).is_some();
            out.push(DetectedRuntime {
                runtime_type: if has_javac { "jdk" } else { "jre" }.to_string(),
                version: ver,
                vendor: if out_txt.contains("OpenJDK") { "OpenJDK" } else { "Java" }.to_string(),
                manager: "system-path".to_string(),
                install_path: String::new(),
                binary_path: bin_path,
                config_source: "PATH".to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        }
    }

    for (cmd, args, rt_type, vendor) in [
        ("python3", &["--version"][..], "python", "CPython"),
        ("node", &["-v"][..], "nodejs", "Node.js"),
        ("npm", &["-v"][..], "npm", "npm"),
        ("php", &["-v"][..], "php", "PHP"),
        ("go", &["version"][..], "go", "Google Go"),
        ("rustc", &["--version"][..], "rust", "Rust"),
    ] {
        if let Some((txt, bin_path)) = run_version_probe(cmd, args) {
            if let Some(ver) = extract_first_semver_like(&txt) {
                out.push(DetectedRuntime {
                    runtime_type: rt_type.to_string(),
                    version: ver,
                    vendor: vendor.to_string(),
                    manager: "system-path".to_string(),
                    install_path: String::new(),
                    binary_path: bin_path,
                    config_source: "PATH".to_string(),
                    active: true,
                    details: BTreeMap::new(),
                });
            }
        }
    }
}

fn run_version_probe(cmd: &str, args: &[&str]) -> Option<(String, String)> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let which_path = Command::new("which")
        .arg(cmd)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| cmd.to_string());
    Some((combined, which_path))
}

fn extract_quoted_or_first_ver(txt: &str) -> Option<String> {
    if let Some(q1) = txt.find('"') {
        if let Some(q2) = txt[q1 + 1..].find('"') {
            let cand = &txt[q1 + 1..q1 + 1 + q2];
            if cand.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return Some(cand.to_string());
            }
        }
    }
    extract_first_semver_like(txt)
}

fn extract_first_semver_like(txt: &str) -> Option<String> {
    for raw_tok in txt.split_whitespace() {
        let tok = raw_tok
            .trim_start_matches("go")
            .trim_start_matches('v')
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_');
        if tok.contains('.') && tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return Some(tok.to_string());
        }
    }
    None
}

fn extract_version_from_path_ancestors(path: &Path) -> Option<String> {
    for comp in path.components().rev() {
        if let Some(s) = comp.as_os_str().to_str() {
            let clean = s.trim_start_matches('v');
            if clean.contains('.') && clean.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn extract_version_from_dir_label(label: &str) -> Option<String> {
    for part in label.split(['/', '\\', '-']) {
        let clean = part
            .trim_start_matches("jdk")
            .trim_start_matches("jre")
            .trim_start_matches("python")
            .trim_start_matches('v');
        if clean.contains('.') && clean.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return Some(clean.to_string());
        }
    }
    None
}

/// Deduplicates `DetectedRuntime` entries cleanly by `(runtime_type, version, install_path, config_source)`.
pub fn deduplicate_runtimes(list: Vec<DetectedRuntime>) -> Vec<DetectedRuntime> {
    let mut map: BTreeMap<(String, String, String, String), DetectedRuntime> = BTreeMap::new();
    for rt in list {
        let key = (
            rt.runtime_type.clone(),
            rt.version.clone(),
            rt.install_path.clone(),
            rt.config_source.clone(),
        );
        map.entry(key)
            .and_modify(|existing| {
                if rt.active {
                    existing.active = true;
                }
                if existing.binary_path.is_empty() && !rt.binary_path.is_empty() {
                    existing.binary_path = rt.binary_path.clone();
                }
            })
            .or_insert(rt);
    }
    map.into_values().collect()
}

#[cfg(test)]
mod tests {
    use crate::{run_deep_scan, DeepScanOptions};
    use std::fs;

    #[test]
    fn test_runtime_matrix_jdk_jre_pyenv_nvm_volta_php_go_rust() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let marker = b"bin-placeholder";

        // 1. JDK 17 vs JRE 8
        fs::create_dir_all(root.join("jvm/temurin-17-jdk/bin")).unwrap();
        fs::create_dir_all(root.join("jvm/temurin-17-jdk/jmods")).unwrap();
        fs::write(
            root.join("jvm/temurin-17-jdk/release"),
            "JAVA_VERSION=\"17.0.8\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n",
        )
        .unwrap();
        fs::write(root.join("jvm/temurin-17-jdk/bin/java"), marker).unwrap();
        fs::write(root.join("jvm/temurin-17-jdk/bin/javac"), marker).unwrap();

        fs::create_dir_all(root.join("jvm/openjdk-8-jre/bin")).unwrap();
        fs::write(
            root.join("jvm/openjdk-8-jre/release"),
            "JAVA_VERSION=\"1.8.0_392\"\nIMPLEMENTOR=\"Red Hat\"\n",
        )
        .unwrap();
        fs::write(root.join("jvm/openjdk-8-jre/bin/java"), marker).unwrap();

        // 2. Python: pyenv + .python-version + venv pyvenv.cfg + conda-meta
        fs::create_dir_all(root.join(".pyenv/versions/3.11.6/bin")).unwrap();
        fs::write(root.join(".pyenv/version"), "3.11.6\n").unwrap();
        fs::write(root.join(".pyenv/versions/3.11.6/bin/python3"), marker).unwrap();

        let proj = root.join("proj");
        fs::create_dir_all(proj.join(".venv")).unwrap();
        fs::write(proj.join(".python-version"), "3.12.1\n").unwrap();
        fs::write(
            proj.join(".venv/pyvenv.cfg"),
            "version_info = 3.11.6\nuv = 0.4.18\n",
        )
        .unwrap();

        fs::create_dir_all(root.join("conda/conda-meta")).unwrap();
        fs::write(
            root.join("conda/conda-meta/python-3.10.13-h0_0.json"),
            r#"{"name":"python","version":"3.10.13"}"#,
        )
        .unwrap();

        // 3. Node.js & npm/pnpm/yarn: nvm (with recursive alias) + volta + Corepack
        let nvm_v = root.join(".nvm/versions/node/v20.10.0");
        fs::create_dir_all(nvm_v.join("bin")).unwrap();
        fs::create_dir_all(nvm_v.join("lib/node_modules/npm")).unwrap();
        fs::create_dir_all(root.join(".nvm/alias/lts")).unwrap();
        fs::write(nvm_v.join("bin/node"), marker).unwrap();
        fs::write(
            nvm_v.join("lib/node_modules/npm/package.json"),
            r#"{"name":"npm","version":"10.2.3"}"#,
        )
        .unwrap();
        fs::write(root.join(".nvm/alias/default"), "lts/iron\n").unwrap();
        fs::write(root.join(".nvm/alias/lts/iron"), "v20.10.0\n").unwrap();

        fs::create_dir_all(root.join(".volta/tools/user")).unwrap();
        fs::write(
            root.join(".volta/tools/user/platform.json"),
            r#"{"node":{"runtime":"20.11.1","npm":"10.4.0"},"yarn":"4.1.0"}"#,
        )
        .unwrap();
        fs::write(
            proj.join("package.json"),
            r#"{"name":"svc","version":"1.0.0","packageManager":"pnpm@8.15.4"}"#,
        )
        .unwrap();

        // 4. PHP (`phpenv`) + Go (`GOROOT/VERSION`) + Rust (`rust-toolchain.toml`)
        fs::create_dir_all(root.join(".phpenv/versions/8.2.12/bin")).unwrap();
        fs::write(root.join(".phpenv/version"), "8.2.12\n").unwrap();
        fs::write(root.join(".phpenv/versions/8.2.12/bin/php"), marker).unwrap();

        fs::create_dir_all(root.join("go/bin")).unwrap();
        fs::write(root.join("go/VERSION"), "go1.22.2\n").unwrap();
        fs::write(
            proj.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.79.0\"\n",
        )
        .unwrap();

        let ds = run_deep_scan(&DeepScanOptions {
            paths: vec![root.to_path_buf()],
            ..Default::default()
        });

        let has_rt = |rt: &str, ver: &str| {
            ds.runtimes
                .iter()
                .any(|r| r.runtime_type == rt && r.version.starts_with(ver))
        };
        assert!(has_rt("jdk", "17.0.8"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("jre", "1.8.0_392"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("python", "3.11.6"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("python", "3.12.1"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("python", "3.10.13"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("nodejs", "20.10.0"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("npm", "10.2.3"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("nodejs", "20.11.1"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("pnpm", "8.15.4"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("php", "8.2.12"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("go", "1.22.2"), "runtimes={:?}", ds.runtimes);
        assert!(has_rt("rust", "1.79.0"), "runtimes={:?}", ds.runtimes);

        let nvm_active = ds
            .runtimes
            .iter()
            .find(|r| r.runtime_type == "nodejs" && r.manager == "nvm" && r.version == "20.10.0")
            .expect("nvm node");
        assert!(nvm_active.active);
    }
}

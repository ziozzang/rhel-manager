use flate2::{write::GzEncoder, Compression};
use rhel_container::{
    scan_archive, scan_containers_storage, scan_diff_dirs, ArchiveFormat, Error, Limits,
    OverlayNamespace,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Cursor, Read, Write},
    path::Path,
};
use tar::{Builder, EntryType, Header};

const DB: &str = "var/lib/rpm/rpmdb.sqlite";
const WAL: &str = "var/lib/rpm/rpmdb.sqlite-wal";
type Item<'a> = (&'a str, &'a [u8], EntryType);
fn tar(items: &[Item]) -> Vec<u8> {
    let mut b = Builder::new(Vec::new());
    for &(name, data, kind) in items {
        let mut h = Header::new_gnu();
        h.set_path(name).unwrap();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        if kind.is_symlink() {
            h.set_link_name(std::str::from_utf8(data).unwrap()).unwrap();
        }
        let bytes = if kind.is_symlink() { &[][..] } else { data };
        h.set_size(bytes.len() as u64);
        h.set_cksum();
        b.append(&h, bytes).unwrap();
    }
    b.into_inner().unwrap()
}
const F: EntryType = EntryType::Regular;
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn save(layers: Vec<Vec<u8>>, diff_override: Option<&str>, gz: bool) -> Vec<u8> {
    let ids: Vec<_> = layers
        .iter()
        .enumerate()
        .map(|(index, l)| {
            format!(
                "sha256:{}",
                diff_override
                    .filter(|_| index == 0)
                    .map(str::to_owned)
                    .unwrap_or_else(|| digest(l))
            )
        })
        .collect();
    let cfg = json!({"rootfs":{"type":"layers","diff_ids":ids}}).to_string();
    let config_name = format!("{}.json", digest(cfg.as_bytes()));
    let names: Vec<_> = (0..layers.len())
        .map(|i| format!("part{i}/layer.tar"))
        .collect();
    let manifest = json!([{"Config":config_name,"Layers":names}]).to_string();
    let bodies: Vec<_> = layers
        .into_iter()
        .map(|l| {
            if gz {
                let mut e = GzEncoder::new(Vec::new(), Compression::fast());
                e.write_all(&l).unwrap();
                e.finish().unwrap()
            } else {
                l
            }
        })
        .collect();
    let mut members = vec![
        ("manifest.json", manifest.as_bytes(), F),
        (&config_name, cfg.as_bytes(), F),
    ];
    // Archive order deliberately disagrees with manifest order.
    members.extend(
        names
            .iter()
            .zip(&bodies)
            .rev()
            .map(|(n, b)| (n.as_str(), b.as_slice(), F)),
    );
    tar(&members)
}
fn scan(bytes: Vec<u8>) -> rhel_container::Result<rhel_container::Databases> {
    scan_archive(
        &mut Cursor::new(bytes),
        ArchiveFormat::Auto,
        Limits::default(),
    )
}
fn content(mut map: rhel_container::Databases, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    map.remove(Path::new(path))
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}
#[test]
fn ordered_gzip_whiteout_and_replacement() {
    let base = tar(&[(DB, b"base", F), (WAL, b"old", F)]);
    let upper = tar(&[
        (DB, b"new", F),
        ("var/lib/rpm/.wh.rpmdb.sqlite-wal", b"", F),
    ]);
    let result = scan(save(vec![base, upper], None, true)).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(content(result, DB), b"new");
}
#[test]
fn opaque_applies_only_to_older_layers() {
    let base = tar(&[(DB, b"base", F), (WAL, b"log", F)]);
    for opaque in [
        "var/.wh..wh..opq",
        "var/lib/rpm/.wh..wh..opq",
        ".wh..wh..opq",
    ] {
        let upper = tar(&[(DB, b"new", F), (opaque, b"", F)]);
        let out = scan(save(vec![base.clone(), upper], None, false)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(content(out, DB), b"new");
    }
}
#[test]
fn removed_ancestor_stays_hidden_under_recreated_directory() {
    let layers = vec![
        tar(&[(WAL, b"hidden", F)]),
        tar(&[("var/.wh.lib", b"", F)]),
        tar(&[(DB, b"top", F)]),
    ];
    let out = scan(save(layers, None, false)).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(content(out, DB), b"top");
}
#[test]
fn aliases_are_image_local_and_special_database_is_rejected() {
    let real = "usr/lib/sysimage/rpm/rpmdb.sqlite";
    let out = scan(save(
        vec![
            tar(&[(DB, b"stale", F)]),
            tar(&[
                (
                    "var/lib/rpm",
                    b"../../usr/lib/sysimage/rpm",
                    EntryType::Symlink,
                ),
                (real, b"real", F),
            ]),
        ],
        None,
        false,
    ))
    .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(content(out, real), b"real");
    for layer in [
        tar(&[(DB, b"/etc/passwd", EntryType::Symlink)]),
        tar(&[(DB, b"", EntryType::Fifo)]),
        tar(&[("var", b"", F), (DB, b"x", F)]),
    ] {
        assert!(scan(save(vec![layer], None, false)).is_err());
    }
}
fn alter_path(bytes: &mut [u8], new: &[u8]) {
    let h = Header::from_byte_slice(&bytes[..512]).clone();
    let mut h = h;
    h.as_mut_bytes()[..100].fill(0);
    h.as_mut_bytes()[..new.len()].copy_from_slice(new);
    h.set_cksum();
    bytes[..512].copy_from_slice(h.as_bytes());
}
#[test]
fn rejects_escape_at_both_tar_boundaries() {
    for name in [b"../outside".as_slice(), b"/outside", b"safe/../../outside"] {
        let mut layer = tar(&[("irrelevant", b"x", F)]);
        alter_path(&mut layer, name);
        assert!(matches!(
            scan(save(vec![layer], None, false)),
            Err(Error::Invalid(_))
        ));
        let mut outer = save(vec![], None, false);
        alter_path(&mut outer, name);
        assert!(matches!(scan(outer), Err(Error::Invalid(_))));
    }
}
#[test]
fn rejects_bad_diff_id_even_in_hidden_lower_layer() {
    let l = tar(&[(DB, b"data", F)]);
    let out = save(
        vec![l, tar(&[(DB, b"replacement", F)])],
        Some(&"f".repeat(64)),
        false,
    );
    assert!(matches!(scan(out), Err(Error::Digest)));
}
#[test]
fn rejects_bad_header_short_body_and_trailing_data() {
    let layer = tar(&[(DB, b"db", F)]);
    let mut bad = layer.clone();
    bad[101] ^= 1;
    let mut tail = layer.clone();
    tail.push(1);
    for data in [bad, layer[..513].to_vec(), tail] {
        assert!(scan(save(vec![data], None, true)).is_err());
    }
}
#[test]
fn rejects_invalid_or_duplicate_markers_and_members() {
    for data in [
        tar(&[(DB, b"a", F), (DB, b"b", F)]),
        tar(&[("var/lib/rpm/.wh.foo", b"x", F)]),
        tar(&[("var/.wh...", b"", F)]),
    ] {
        assert!(scan(save(vec![data], None, false)).is_err());
    }
}
#[test]
fn no_fallback_from_invalid_oci_declaration() {
    let out = tar(&[("index.json", b"{}", F), ("manifest.json", b"[]", F)]);
    assert!(matches!(scan(out), Err(Error::Invalid(_))));
}
#[test]
fn budgets_include_discarded_content() {
    let archive = save(vec![tar(&[("unrelated", &[1; 8192], F)])], None, true);
    let low = Limits {
        decoded_bytes: 4096,
        ..Limits::default()
    };
    assert!(matches!(
        scan_archive(&mut Cursor::new(archive), ArchiveFormat::Auto, low),
        Err(Error::Limit(_))
    ));
}
fn write(dir: &Path, path: &str, data: &[u8]) {
    let p = dir.join(path);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}
#[test]
fn native_user_opaque_and_same_layer_replacement() {
    let top = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    write(base.path(), WAL, b"stale");
    write(top.path(), DB, b"new");
    let d = File::open(top.path().join("var/lib/rpm")).unwrap();
    let set = rustix::fs::fsetxattr(
        d,
        "user.overlay.opaque",
        b"y",
        rustix::fs::XattrFlags::empty(),
    );
    if set == Err(rustix::io::Errno::OPNOTSUPP) {
        eprintln!("filesystem lacks user xattrs");
        return;
    }
    set.unwrap();
    let files = [
        File::open(top.path()).unwrap(),
        File::open(base.path()).unwrap(),
    ];
    let out = scan_diff_dirs(&files, OverlayNamespace::User, Limits::default()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(content(out, DB), b"new");
}
#[test]
fn native_symlink_escape_fails_closed() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/etc", t.path().join("var")).unwrap();
    assert!(matches!(
        scan_diff_dirs(
            &[File::open(t.path()).unwrap()],
            OverlayNamespace::User,
            Limits::default()
        ),
        Err(Error::Unsupported("link on an RPM lookup path"))
    ));
}
#[test]
fn containers_storage_follows_named_parents_and_rejects_cycles() {
    let t = tempfile::tempdir().unwrap();
    let graph = t.path();
    let top = "a".repeat(64);
    let parent = "b".repeat(64);
    let id = "c".repeat(64);
    write(
        graph,
        "overlay-images/images.json",
        json!([{"id":id,"layer":top}]).to_string().as_bytes(),
    );
    write(graph, &format!("overlay/{parent}/diff/{WAL}"), b"log");
    write(graph, &format!("overlay/{top}/diff/{DB}"), b"db");
    let scan = || {
        scan_containers_storage(
            &File::open(graph).unwrap(),
            &id,
            OverlayNamespace::User,
            Limits::default(),
        )
    };
    write(
        graph,
        "overlay-layers/layers.json",
        json!([{"id":parent},{"id":top,"parent":parent}])
            .to_string()
            .as_bytes(),
    );
    assert_eq!(scan().unwrap().len(), 2);
    for p in [&top, "../no", ""] {
        let layers = if p.is_empty() {
            json!([])
        } else {
            json!([{"id":top,"parent":p}])
        };
        write(
            graph,
            "overlay-layers/layers.json",
            layers.to_string().as_bytes(),
        );
        assert!(scan().is_err());
    }
}

#[test]
fn outer_links_are_resolved_only_within_the_catalog() {
    let l = tar(&[(DB, b"image", F)]);
    let cfg = json!({"rootfs":{"type":"layers","diff_ids":[format!("sha256:{}",digest(&l))]}})
        .to_string();
    let name = format!("{}.json", digest(cfg.as_bytes()));
    let m = json!([{"Config":name,"Layers":["first/layer.tar"]}]).to_string();
    for (link, ok) in [
        ("../data.tar", true),
        ("../../data.tar", false),
        ("/etc/shadow", false),
        ("layer.tar", false),
    ] {
        let outer = tar(&[
            ("manifest.json", m.as_bytes(), F),
            (&name, cfg.as_bytes(), F),
            ("first/layer.tar", link.as_bytes(), EntryType::Symlink),
            ("data.tar", &l, F),
        ]);
        assert_eq!(scan(outer).is_ok(), ok);
    }
}
#[test]
fn pax_and_gnu_extended_paths_obey_the_same_rules() {
    for name in [DB, "../outside"] {
        let mut b = Builder::new(Vec::new());
        b.append_pax_extensions([("path", name.as_bytes())])
            .unwrap();
        let mut h = Header::new_gnu();
        h.set_path("placeholder").unwrap();
        h.set_size(2);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &b"db"[..]).unwrap();
        let pax = scan(save(vec![b.into_inner().unwrap()], None, false));
        let gnu = scan(save(
            vec![tar(&[
                ("././@LongLink", name.as_bytes(), EntryType::GNULongName),
                ("placeholder", b"db", F),
            ])],
            None,
            false,
        ));
        for result in [pax, gnu] {
            if name == DB {
                assert_eq!(content(result.unwrap(), DB), b"db");
            } else {
                assert!(matches!(result, Err(Error::Invalid(_))));
            }
        }
    }
}
#[test]
fn native_file_whiteout_and_opaque_x_preserve_siblings() {
    let top = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    write(base.path(), WAL, b"log");
    write(base.path(), DB, b"old");
    write(top.path(), DB, b"");
    let set = rustix::fs::fsetxattr(
        File::open(top.path().join(DB)).unwrap(),
        "user.overlay.whiteout",
        b"y",
        rustix::fs::XattrFlags::empty(),
    );
    if set == Err(rustix::io::Errno::OPNOTSUPP) {
        return;
    }
    set.unwrap();
    let set = rustix::fs::fsetxattr(
        File::open(top.path().join("var/lib/rpm")).unwrap(),
        "user.overlay.opaque",
        b"x",
        rustix::fs::XattrFlags::empty(),
    );
    if set == Err(rustix::io::Errno::OPNOTSUPP) {
        eprintln!("filesystem lacks user xattrs");
        return;
    }
    set.unwrap();
    let files = [
        File::open(top.path()).unwrap(),
        File::open(base.path()).unwrap(),
    ];
    let out = scan_diff_dirs(&files, OverlayNamespace::User, Limits::default()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(content(out, WAL), b"log");
}
#[test]
fn spool_budget_includes_database_and_wal_and_accepts_a_selected_directory() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = save(
        vec![tar(&[(DB, b"data", F), (WAL, b"wal", F)])],
        None,
        false,
    );
    for budget in [6, 7] {
        let limits = Limits {
            temporary_directory: Some(dir.path()),
            database_total_bytes: budget,
            ..Limits::default()
        };
        let result = scan_archive(&mut Cursor::new(&bytes), ArchiveFormat::Auto, limits);
        if budget == 6 {
            assert!(matches!(result, Err(Error::Limit(_))));
        } else {
            assert_eq!(result.unwrap().len(), 2);
        }
    }
}
#[test]
fn limits_do_not_spool_a_hidden_old_database() {
    let low = Limits {
        database_bytes: 3,
        ..Limits::default()
    };
    let old = tar(&[(DB, b"larger", F)]);
    let new = tar(&[(DB, b"new", F)]);
    assert!(matches!(
        scan_archive(
            &mut Cursor::new(save(vec![old.clone()], None, false)),
            ArchiveFormat::Auto,
            low
        ),
        Err(Error::Limit(_))
    ));
    let out = scan_archive(
        &mut Cursor::new(save(vec![old, new], None, false)),
        ArchiveFormat::Auto,
        low,
    )
    .unwrap();
    assert_eq!(content(out, DB), b"new");
}
#[test]
fn oci_checks_sizes_and_hashes_of_manifest_config_and_layer() {
    let raw = tar(&[(DB, b"db", F)]);
    let packed = ruzstd::encoding::compress_to_vec(
        raw.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let cfg = json!({"rootfs":{"type":"layers","diff_ids":[format!("sha256:{}",digest(&raw))]}})
        .to_string();
    fn desc(bytes: &[u8], mime: &str) -> serde_json::Value {
        json!({"digest":format!("sha256:{}",digest(bytes)),"size":bytes.len(),"mediaType":mime})
    }
    let layer = desc(&packed, "application/vnd.oci.image.layer.v1.tar+zstd");
    let config = desc(cfg.as_bytes(), "application/vnd.oci.image.config.v1+json");
    for defect in ["ok", "size", "manifest", "config", "layer"] {
        let mut l = layer.clone();
        if defect == "size" {
            l["size"] = json!(1);
        }
        let m = json!({"schemaVersion":2,"layers":[l],"config":config}).to_string();
        let index=json!({"schemaVersion":2,"manifests":[desc(m.as_bytes(),"application/vnd.oci.image.manifest.v1+json")]}).to_string();
        let mpath = format!("blobs/sha256/{}", digest(m.as_bytes()));
        let cpath = format!("blobs/sha256/{}", digest(cfg.as_bytes()));
        let lpath = format!("blobs/sha256/{}", digest(&packed));
        let mut mb = m.into_bytes();
        let mut cb = cfg.as_bytes().to_vec();
        let mut lb = packed.clone();
        match defect {
            "manifest" => mb[0] ^= 1,
            "config" => cb[0] ^= 1,
            "layer" => {
                let end = lb.len() - 1;
                lb[end] ^= 1;
            }
            _ => (),
        }
        let result = scan(tar(&[
            ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#, F),
            ("index.json", index.as_bytes(), F),
            (&mpath, &mb, F),
            (&cpath, &cb, F),
            (&lpath, &lb, F),
        ]));
        if defect == "ok" {
            assert_eq!(content(result.unwrap(), DB), b"db");
        } else {
            assert!(result.is_err(), "{defect}");
        }
    }
}
#[test]
fn overlay2_image_chain_matches_config_order_and_validates_cache_ids() {
    let graph = tempfile::tempdir().unwrap();
    let g = graph.path();
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let first = format!("sha256:{a}");
    let second = format!("sha256:{b}");
    let cfg = json!({"rootfs":{"type":"layers","diff_ids":[first,second]}}).to_string();
    let id = digest(cfg.as_bytes());
    write(
        g,
        &format!("image/overlay2/imagedb/content/sha256/{id}"),
        cfg.as_bytes(),
    );
    let chain = digest(format!("{first} {second}").as_bytes());
    let built = String::from("ug2xf9f0tc9h2k0p46r20mcfg");
    for (key, diff, cache) in [(&a, &first, &a), (&chain, &second, &built)] {
        let dir = format!("image/overlay2/layerdb/sha256/{key}");
        write(g, &format!("{dir}/diff"), diff.as_bytes());
        write(g, &format!("{dir}/cache-id"), cache.as_bytes());
    }
    write(g, &format!("overlay2/{a}/diff/{DB}"), b"old");
    write(g, &format!("overlay2/{a}/diff/{WAL}"), b"log");
    write(g, &format!("overlay2/{built}/diff/{DB}"), b"new");
    let scan = || {
        rhel_container::scan_overlay2(
            &File::open(g).unwrap(),
            &id,
            OverlayNamespace::User,
            Limits::default(),
        )
    };
    let out = scan().unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(content(out, DB), b"new");
    write(
        g,
        &format!("image/overlay2/layerdb/sha256/{chain}/cache-id"),
        b"../wrong",
    );
    assert!(scan().is_err());
}

#[test]
fn image_inventory_reads_release_from_visible_top_layer() {
    let old = tar(&[
        ("etc/os-release", b"ID=stale", F),
        ("usr/lib/os-release", b"ID=old", F),
        (DB, b"rpm", F),
    ]);
    let new = tar(&[
        (
            "etc/os-release",
            b"../usr/lib/os-release",
            EntryType::Symlink,
        ),
        ("usr/lib/os-release", b"ID=rhel\nVERSION_ID=9", F),
    ]);
    let (_, _, mut files) = rhel_container::scan_image_inventory(
        &mut Cursor::new(save(vec![old, new], None, false)),
        ArchiveFormat::Auto,
        Limits::default(),
    )
    .unwrap();
    assert!(!files.contains_key(Path::new("etc/os-release")));
    let mut release = String::new();
    files
        .remove(Path::new("usr/lib/os-release"))
        .unwrap()
        .read_to_string(&mut release)
        .unwrap();
    assert_eq!(release, "ID=rhel\nVERSION_ID=9");
}

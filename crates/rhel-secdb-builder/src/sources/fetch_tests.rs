#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;

#[derive(Default)]
struct Replay {
    pages: RefCell<VecDeque<Page>>,
    requests: RefCell<Vec<Url>>,
}
impl Replay {
    fn new(bodies: Vec<Vec<u8>>) -> Self {
        Self {
            pages: RefCell::new(
                bodies
                    .into_iter()
                    .map(|body| Page { body, link: None })
                    .collect(),
            ),
            ..Self::default()
        }
    }
}
impl Get for Replay {
    fn get(&self, url: &Url, limit: usize) -> Result<Page> {
        self.requests.borrow_mut().push(url.clone());
        let page = self
            .pages
            .borrow_mut()
            .pop_front()
            .context("fixture transport interrupted")?;
        ensure!(page.body.len() <= limit, "fixture exceeds limit");
        Ok(page)
    }
}
const T: &str = "2026-12-01T00:00:00Z";
fn ts() -> Timestamp {
    crate::sources::instant(T).unwrap()
}
fn read(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn b(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

#[test]
fn nvd_paging_is_complete_and_atomic() {
    let page: Value =
        serde_json::from_slice(include_bytes!("../../tests/fixtures/nvd.json")).unwrap();
    let mut first = page.clone();
    first["totalResults"] = json!(2);
    let mut second = first.clone();
    second["startIndex"] = json!(1);
    second["vulnerabilities"][0]["cve"]["id"] = json!("CVE-2024-0001");
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("in.jsonl");
    for bad in [Vec::new(), vec![b(&first)], vec![b(&first), b(&first)]] {
        assert!(run(&Replay::new(bad), Feed::Nvd, ts(), &dest).is_err());
        assert!(!dest.exists());
    }
    let pages = Replay::new(vec![b(&first), b(&second)]);
    assert_eq!(run(&pages, Feed::Nvd, ts(), &dest).unwrap(), 2);
    assert!(pages.requests.borrow()[1]
        .query()
        .unwrap()
        .contains("startIndex=1"));
    let output = read(&dest);
    assert_eq!(output[0]["count"], 2);
    assert_eq!(output[1]["advisory"], "CVE-2024-0001");
    let before = fs::read(&dest).unwrap();
    assert!(run(&Replay::new(vec![b(&page)]), Feed::Nvd, ts(), &dest).is_err());
    assert_eq!(fs::read(&dest).unwrap(), before);
}

#[test]
fn ghsa_links_must_stay_on_the_public_feed() {
    let base = Url::parse("https://api.github.com/advisories?page=1").unwrap();
    for url in [
        "http://api.github.com/advisories",
        "https://evil.example/advisories",
        "https://user@api.github.com/advisories",
        "/different",
    ] {
        assert!(next_link(&format!("<{url}>; rel=\"next\""), &base).is_err());
    }
    let doc: Value =
        serde_json::from_slice(include_bytes!("../../tests/fixtures/ghsa.json")).unwrap();
    let pages = Replay::new(vec![b(&json!([doc])), b(&json!([]))]);
    pages.pages.borrow_mut()[0].link = Some("<?page=2>; rel=\"next\"".into());
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        run(&pages, Feed::Ghsa, ts(), &tmp.path().join("a")).unwrap(),
        1
    );
    assert_eq!(pages.requests.borrow().len(), 2);
}

#[test]
fn kev_removals_use_only_complete_catalogs() {
    let partial = include_bytes!("../../tests/fixtures/kev-six.json");
    assert!(catalog(partial).is_err());
    let mut old: Value = serde_json::from_slice(partial).unwrap();
    old["count"] = json!(1);
    let fresh = json!({"dateReleased":"2026-12-01T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-12-01"}]});
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("kev");
    let old = b(&old);
    run(
        &Replay::new(vec![b(&fresh)]),
        Feed::Kev {
            previous: Some(&old),
        },
        ts(),
        &dest,
    )
    .unwrap();
    let rows = read(&dest);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1]["advisory"], "CVE-2023-4911");
    assert_eq!(rows[1]["withdrawn"], true);
    assert_eq!(rows[2]["withdrawn"], false);
    assert!(run(
        &Replay::new(vec![old]),
        Feed::Kev {
            previous: Some(&b(&fresh))
        },
        ts(),
        &tmp.path().join("bad")
    )
    .is_err());
}

fn gzip(text: &str) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(text.as_bytes()).unwrap();
    encoder.finish().unwrap()
}
const EPSS: &str = include_str!("../../tests/fixtures/epss.csv");

#[test]
fn epss_keeps_lower_daily_probability_and_exact_decimals() {
    let date = Date::new(2026, 11, 30).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("epss");
    assert_eq!(
        run(
            &Replay::new(vec![gzip(EPSS)]),
            Feed::Epss { date },
            ts(),
            &dest
        )
        .unwrap(),
        6
    );
    let records = read(&dest);
    let oracle: Value =
        serde_json::from_slice(include_bytes!("../../tests/fixtures/first.json")).unwrap();
    for r in oracle["data"].as_array().unwrap() {
        let row = records.iter().find(|x| x["advisory"] == r["cve"]).unwrap();
        let csv = EPSS
            .lines()
            .find(|line| line.starts_with(r["cve"].as_str().unwrap()))
            .unwrap();
        assert_eq!(
            format!(
                "{},{},{}",
                r["cve"].as_str().unwrap(),
                row["source_facts"]["epss"].as_str().unwrap(),
                row["source_facts"]["percentile"].as_str().unwrap()
            ),
            csv
        );
        for k in ["epss", "percentile"] {
            assert_eq!(
                row["source_facts"][k]
                    .as_str()
                    .unwrap()
                    .trim_end_matches('0'),
                r[k].as_str().unwrap().trim_end_matches('0')
            );
        }
    }
    let next = date.tomorrow().unwrap();
    let new = tmp.path().join("later");
    let revised = EPSS
        .replace("2026-11-30", "2026-12-01")
        .replace("0.30832", "0.000100000");
    run(
        &Replay::new(vec![gzip(&revised)]),
        Feed::Epss { date: next },
        ts(),
        &new,
    )
    .unwrap();
    let later = read(&new)
        .into_iter()
        .find(|r| r["advisory"] == "CVE-2024-3094")
        .unwrap();
    assert_eq!(later["facts"][0]["metrics"][0]["value"], "0.000100000");
    assert_eq!(later["facts"][0]["metrics"][0]["version"], "v2026.06.15");
    assert!(later["modified_us"].as_i64() > records[1]["modified_us"].as_i64());
}

#[test]
fn epss_rejects_broken_gzip_wrong_date_and_preserves_legacy_missing_percentile() {
    let day = Date::new(2021, 4, 14).unwrap();
    let mut old = Vec::new();
    epss_day(&gzip("cve,epss\nCVE-2020-5902,0.65117\n"), day, |d| {
        old.push(d);
        Ok(())
    })
    .unwrap();
    assert_eq!(old[0].facts[0]["metrics"].as_array().unwrap().len(), 1);
    assert!(epss_day(&gzip(EPSS), day, |_| Ok(())).is_err());
    let mut broken = gzip(EPSS);
    broken.pop();
    assert!(epss_day(&broken, day, |_| Ok(())).is_err());
}

#[test]
fn csaf_delta_deletion_wins_over_older_change_and_paths_are_scoped() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("vex");
    let start = crate::sources::instant("2020-01-01T00:00:00Z").unwrap();
    let p = Replay::new(vec![
        b"2024/cve-2024-3094.json,2025-01-01T00:00:00Z\n".to_vec(),
        b"2024/cve-2024-3094.json,2025-11-01T00:00:00Z\n".to_vec(),
    ]);
    run(
        &p,
        Feed::CsafChanges {
            advisories: false,
            since: start,
        },
        ts(),
        &dest,
    )
    .unwrap();
    assert_eq!(read(&dest)[1]["withdrawn"], true);
    assert_eq!(
        read(&dest)[1]["facts"][0]["vulnerabilities"],
        json!(["CVE-2024-3094"])
    );
    assert_eq!(p.requests.borrow().len(), 2);
    let p = Replay::new(vec![
        b"//example.test/a.json,2025-01-01T00:00:00Z\n".to_vec()
    ]);
    assert!(run(
        &p,
        Feed::CsafChanges {
            advisories: false,
            since: start
        },
        ts(),
        &tmp.path().join("bad")
    )
    .is_err());
}

#[test]
fn shuffled_daily_rows_give_identical_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let run_one = |raw: &str, target: &str| {
        let dest = tmp.path().join(target);
        run(
            &Replay::new(vec![gzip(raw)]),
            Feed::Epss {
                date: Date::new(2026, 11, 30).unwrap(),
            },
            ts(),
            &dest,
        )
        .unwrap();
        fs::read(dest).unwrap()
    };
    let mut lines = EPSS.lines().collect::<Vec<_>>();
    lines[2..].reverse();
    assert_eq!(run_one(EPSS, "a"), run_one(&lines.join("\n"), "b"));
}

#[test]
fn kev_output_can_seed_the_next_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let make = |id: &str, t: &str| {
        b(
            &json!({"count":1,"dateReleased":t,"vulnerabilities":[{"cveID":id,"dateAdded":"2026-01-01"}]}),
        )
    };
    let first = dir.path().join("a");
    let next = dir.path().join("b");
    run(
        &Replay::new(vec![make("CVE-2026-1234", "2026-01-01T10:00:00Z")]),
        Feed::Kev { previous: None },
        ts(),
        &first,
    )
    .unwrap();
    run(
        &Replay::new(vec![make("CVE-2026-1235", "2026-01-02T10:00:00Z")]),
        Feed::Kev {
            previous: Some(&fs::read(first).unwrap()),
        },
        ts(),
        &next,
    )
    .unwrap();
    let rows = read(&next);
    assert_eq!(rows[1]["withdrawn"], true);
    assert_eq!(rows[2]["withdrawn"], false);
}

#[test]
fn transient_http_failure_retries_and_length_limit_rejects() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = std::thread::spawn(move || {
        for (status, length, body) in [
            ("503 Unavailable", 0, ""),
            ("200 OK", 2, "ok"),
            ("200 OK", 2000, ""),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            for line in BufReader::new(&stream).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            )
            .unwrap();
        }
    });
    let http = Https(
        Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap(),
        Instant::now() + Duration::from_secs(5),
    );
    assert_eq!(http.get(&url, 3).unwrap().body, b"ok");
    assert!(http.get(&url, 3).is_err());
    server.join().unwrap();
    let tls = Https(
        Client::builder().https_only(true).build().unwrap(),
        Instant::now() + Duration::from_secs(3),
    );
    assert!(tls.get(&url, 3).is_err());
}

#[test]
fn retry_headers_respect_quota_for_both_responses_and_run_deadline() {
    let url = Url::parse("https://api.github.com/advisories").unwrap();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
    headers.insert(
        "x-ratelimit-reset",
        (ts().as_second() + 3600).to_string().parse().unwrap(),
    );
    headers.insert(RETRY_AFTER, "90".parse().unwrap());
    let http = Https(Client::new(), Instant::now() + Duration::from_secs(5));
    for status in [403, 429] {
        let wait = retry_delay(
            &url,
            reqwest::StatusCode::from_u16(status).unwrap(),
            &headers,
            Duration::from_secs(1),
            ts(),
        )
        .unwrap();
        assert_eq!(wait, Duration::from_secs(3601));
        assert!(http.wait(wait).is_err());
    }
    let expired = Https(Client::new(), Instant::now());
    assert!(expired.get(&url, 1).is_err());
    assert!(Replay::new(vec![vec![0; 2]]).get(&url, 1).is_err());
}

#[test]
fn link_grammar_and_ghsa_daily_enrichment() {
    let base = Url::parse("https://api.github.com/advisories").unwrap();
    let header = r#"<?after=a,b>; title="p, q; \"hi\""; REL="prev NEXT", <?after=c>; rel=last"#;
    assert_eq!(
        next_link(header, &base).unwrap().unwrap().query(),
        Some("after=a,b")
    );
    assert!(next_link("<?after=2>; rel=next", &base).unwrap().is_some());
    assert!(next_link("<?after=2>; rel=\"next", &base).is_err());
    let first: Value =
        serde_json::from_slice(include_bytes!("../../tests/fixtures/ghsa.json")).unwrap();
    let mut second = first.clone();
    second["epss"] = json!({"percentage":0.42});
    let dir = tempfile::tempdir().unwrap();
    let pages = Replay::new(vec![b(&json!([first])), b(&json!([second]))]);
    pages.pages.borrow_mut()[0].link = Some("<?after=2>; rel=next".into());
    assert_eq!(
        run(&pages, Feed::Ghsa, ts(), &dir.path().join("rows")).unwrap(),
        1
    );
}

#[test]
fn interrupted_nvd_reuses_first_page_and_accepts_a_growing_catalog() {
    let page: Value =
        serde_json::from_slice(include_bytes!("../../tests/fixtures/nvd.json")).unwrap();
    let mut first = page.clone();
    first["totalResults"] = json!(2);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("bundle");
    let window = || Feed::NvdChanges {
        since: ts() - jiff::SignedDuration::from_hours(1),
        until: ts(),
    };
    assert!(
        super::super::resume::collect(Replay::new(vec![b(&first)]), window(), ts(), &dest).is_err()
    );
    assert!(crate::sources::resume::checkpoint_path(&dest).exists());
    assert!(!dest.exists());
    let page_at = |offset: usize, id: &str| {
        let mut p = page.clone();
        p["startIndex"] = json!(offset);
        p["totalResults"] = json!(3);
        p["vulnerabilities"][0]["cve"]["id"] = json!(id);
        b(&p)
    };
    let pages = Replay::new(vec![
        page_at(1, "CVE-2024-1000"),
        page_at(2, "CVE-2024-1001"),
    ]);
    assert_eq!(
        super::super::resume::collect(pages, window(), ts(), &dest).unwrap(),
        3
    );
    assert!(!crate::sources::resume::checkpoint_path(&dest).exists());
    assert_eq!(read(&dest)[0]["mode"], "revisions");
    assert_eq!(read(&dest)[0]["publisher"], read(&dest)[1]["source"]);
}

#[test]
fn csaf_skips_nonsecurity_and_quarantines_one_bad_document_in_a_small_batch() {
    let good = include_bytes!("../../tests/fixtures/cve-2024-3094.json");
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("delta");
    let changes=b"2024/cve-2024-3094.json,2026-12-01T00:00:00Z\n2024/cve-2024-3095.json,2026-12-01T00:00:00Z\n";
    let stale = Replay::new(vec![changes.to_vec(), vec![], good.to_vec(), good.to_vec()]);
    let mut latest: serde_json::Value = serde_json::from_slice(good).unwrap();
    latest["document"]["tracking"]["current_release_date"] = "2026-12-01T00:00:00Z".into();
    let good = serde_json::to_vec(&latest).unwrap();
    let pages = Replay::new(vec![changes.to_vec(), vec![], good.clone(), good.clone()]);
    let since = ts() - jiff::SignedDuration::from_hours(1);
    assert!(run(
        &stale,
        Feed::CsafChanges {
            advisories: false,
            since
        },
        ts(),
        &dest
    )
    .is_err());
    assert!(!dest.exists());
    assert_eq!(
        run(
            &pages,
            Feed::CsafChanges {
                advisories: false,
                since
            },
            ts(),
            &dest
        )
        .unwrap(),
        1
    );
    assert_eq!(read(&dest)[0]["rejected"][0][0], "2024/cve-2024-3095.json");
    assert_eq!(
        read(&dest)[1]["modified_us"],
        parse_csaf(&good).unwrap().modified_us
    );
    let pages = Replay::new(vec![
        b"2024/rhba-2024_1234.json,2026-12-01T00:00:00Z\n".to_vec(),
        b"2024/rhsa-2024_1234.json,2026-12-01T00:00:00Z\n".to_vec(),
    ]);
    let out = dir.path().join("advisories");
    run(
        &pages,
        Feed::CsafChanges {
            advisories: true,
            since,
        },
        ts(),
        &out,
    )
    .unwrap();
    assert_eq!(pages.requests.borrow().len(), 2);
    let rows = read(&out);
    assert_eq!(rows[1]["advisory"], "RHSA-2024:1234");
    assert_eq!(rows[1]["facts"], json!([]));
    assert!(rows[1]["source_facts"].is_null());
}

#[test]
fn resume_recovers_after_a_publisher_replaces_an_invalid_page() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("out");
    let fetch =
        |body| super::super::resume::collect(Replay::new(vec![body]), Feed::Nvd, ts(), &dest);
    assert!(fetch(b"invalid JSON".to_vec()).is_err());
    assert_eq!(
        fetch(include_bytes!("../../tests/fixtures/nvd.json").to_vec()).unwrap(),
        1
    );
}

#[test]
fn a_completed_spool_uses_the_output_filesystem_and_respects_umask() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let stage = Stage::new(Source::Kev, ts(), dir.path()).unwrap();
    let dest = dir.path().join("out");
    stage
        .finish(&dest, "catalog", "snapshot", || Ok(()))
        .unwrap();
    let meta = fs::metadata(&dest).unwrap();
    assert_eq!(meta.dev(), fs::metadata(dir.path()).unwrap().dev());
    assert_eq!(meta.permissions().mode() & 0o707, 0o600);
    assert_eq!(read(&dest)[0]["publisher"], "KEV");
}

#[test]
fn redirects_accept_official_https_delivery_and_reject_unrelated_origins() {
    let origin = Url::parse("https://vuln.go.dev/vulndb.zip").unwrap();
    for (s, expected) in [
        ("https://vuln.go.dev/archive", true),
        ("https://storage.googleapis.com/go-vulndb/archive", true),
        ("http://vuln.go.dev/archive", false),
        ("https://example.org/archive", false),
        ("https://user@storage.googleapis.com/archive", false),
    ] {
        assert_eq!(
            redirect_allowed(&origin, &Url::parse(s).unwrap(), 1),
            expected
        );
    }
    assert!(!redirect_allowed(&origin, &origin, 6));
}

#[path = "../../tests/interop/core_revisions.rs"]
mod core_revisions;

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
    fn get(&self, url: &Url, _: usize) -> Result<Page> {
        self.requests.borrow_mut().push(url.clone());
        self.pages
            .borrow_mut()
            .pop_front()
            .context("fixture transport interrupted")
    }
}
const T: &str = "2026-12-01T00:00:00Z";
fn ts() -> DateTime<Utc> {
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
    let date = NaiveDate::from_ymd_opt(2026, 11, 30).unwrap();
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
        for k in ["epss", "percentile"] {
            assert_eq!(
                row["source_facts"][k]
                    .as_str()
                    .unwrap()
                    .parse::<f64>()
                    .unwrap(),
                r[k].as_str().unwrap().parse::<f64>().unwrap()
            );
        }
    }
    let next = date.succ_opt().unwrap();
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
    let day = NaiveDate::from_ymd_opt(2021, 4, 14).unwrap();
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
                date: NaiveDate::from_ymd_opt(2026, 11, 30).unwrap(),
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
    );
    assert_eq!(http.get(&url, 3).unwrap().body, b"ok");
    assert!(http.get(&url, 3).is_err());
    server.join().unwrap();
    let tls = Https(Client::builder().https_only(true).build().unwrap());
    assert!(tls.get(&url, 3).is_err());
}

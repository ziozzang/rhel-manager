# 공개 피드 회귀 자료

2026-12-01 고정한 표본입니다. 시험은 저장한 바이트를 읽습니다.

| 파일 | 출처와 대조 대상 |
|---|---|
| cve-2022-3602.json | 제품·아키텍처별 OpenSSL 수정 RPM. [Red Hat VEX](https://security.access.redhat.com/data/csaf/v2/vex/2022/cve-2022-3602.json) |
| cve-2024-3094.json | RHEL 9 xz-libs의 영향 없음. [Red Hat VEX](https://security.access.redhat.com/data/csaf/v2/vex/2024/cve-2024-3094.json) |
| kev-six.json | 리뷰의 CVE 6개 중 목록에 있는 glibc 1개만 발췌했습니다. 발행 당시 전체 건수 1,810을 보존해 불완전한 목록 거부도 확인합니다. [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) |
| epss.csv · first.json | 2026-11-30 EPSS 일일 CSV에서 원래 머리말과 해당 CVE 6행을 발췌해 별도 API 응답과 대조합니다. [공식 날짜별 CSV](https://raw.githubusercontent.com/empiricalsec/epss_scores/main/2026/epss_scores-2026-11-30.csv.gz) · [FIRST 날짜별 API](https://api.first.org/data/v1/epss?date=2026-11-30&cve=CVE-2024-3094,CVE-2023-4911,CVE-2023-38545,CVE-2023-0464,CVE-2022-3786,CVE-2022-3602) |
| osv.json · ghsa.json | 같은 lodash 공지의 두 표현입니다. 수정 경계 4.17.21을 대조합니다. [OSV](https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm) · [GitHub](https://api.github.com/advisories/GHSA-35jh-r3h4-6jhm) |
| rustsec.json | time 크레이트의 독립 구간 8개. [RustSec OSV 레코드](https://storage.googleapis.com/osv-vulnerabilities/crates.io/RUSTSEC-2020-0071.json) |
| go.json · go-stream.zip | Go 표준 라이브러리 수정 경계 2개. ZIP은 이 JSON을 공식 배포와 같은 데이터 디스크립터 방식으로 재포장한 단일 항목 시험 파일입니다. [Go VulnDB](https://vuln.go.dev/ID/GO-2022-0191.json) |
| nvd.json | xz CVE의 CPE 트리와 기관별 지표가 포함된 응답 한 페이지. [NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094) |

| 추가 고정 자료 | 대조 기준 |
|---|---|
| maven.json | Log4j 보안 공지의 세 수정 분기. [OSV 원문](https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q) |
| pypi.json | Python requests의 시작 버전 2.3.0과 수정 버전 2.31.0. [OSV 원문](https://api.osv.dev/v1/vulns/GHSA-j8r2-6x86-q33q) |
| ecosystem.tsv | Node semver, Cargo의 오프라인 버전 선택, Go x/mod/semver, Python packaging, Apache Maven ComparableVersion의 비교 결과. 재생성은 `python3 ecosystem_oracles.py`로 합니다. |
| epss-previous.csv | 2026년 11월 29일 같은 6개 CVE의 원래 CSV 행. 다음날 CVE-2023-4911의 점수가 0.72601에서 0.63769로 내려간 것을 실제 반입기에서 대조합니다. [공식 일일 자료](https://epss.empiricalsecurity.com/epss_scores-2026-11-29.csv.gz) |

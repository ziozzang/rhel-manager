//! Multi-ecosystem version comparison engine for non-RPM packages & runtimes:
//! Cargo (SemVer), Go modules (`vX.Y.Z` + pseudo-versions), Maven/JVM (`1.8.0_392`, `.Final`, `.RELEASE`, `-SNAPSHOT`),
//! NPM, PyPI (PEP 440), Composer/PHP, and toolchain runtimes (JDK/JRE, Python, Node.js, PHP).

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Num(u64),
    Qualifier(i32, String),
}

fn normalize_version_str(raw: &str) -> &str {
    let s = raw.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    // Strip SemVer build metadata (`+build123`) which has no precedence impact
    match s.split_once('+') {
        Some((base, _)) => base,
        None => s,
    }
}

fn qualifier_rank(q: &str) -> Option<i32> {
    match q.to_ascii_lowercase().as_str() {
        "dev" | "devel" => Some(-50),
        "snapshot" | "nightly" => Some(-40),
        "alpha" | "a" => Some(-30),
        "beta" | "b" => Some(-20),
        "milestone" | "m" | "pre" | "preview" => Some(-15),
        "rc" | "cr" => Some(-10),
        // Neutral release qualifiers (equivalent to 0 / release)
        "final" | "ga" | "release" => Some(0),
        // Post-release qualifiers
        "sp" | "post" | "p" | "u" => Some(10),
        _ => None,
    }
}

fn tokenize(ver: &str) -> (Vec<u64>, Vec<Token>) {
    let clean = normalize_version_str(ver);
    // Split into core numeric release prefix vs pre-release/qualifier tail when `-` appears
    // Also handle Java `1.8.0_392` (`_` separates update number as numeric segment) and `.Final`
    let mut core_nums: Vec<u64> = Vec::new();
    let mut tail_tokens: Vec<Token> = Vec::new();
    let mut in_tail = false;

    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' || b == b'_' {
            i += 1;
            continue;
        }
        if b == b'-' {
            in_tail = true;
            i += 1;
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let num_str = &clean[start..i];
            // Cap long Go pseudo-version timestamps safely
            let val = num_str.parse::<u64>().unwrap_or(u64::MAX);
            if !in_tail {
                core_nums.push(val);
            } else {
                tail_tokens.push(Token::Num(val));
            }
        } else if b.is_ascii_alphabetic() {
            in_tail = true;
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let word = &clean[start..i];
            if let Some(rank) = qualifier_rank(word) {
                if rank != 0 {
                    tail_tokens.push(Token::Qualifier(rank, word.to_ascii_lowercase()));
                }
            } else {
                // Arbitrary pre-release identifier (SemVer lexical pre-release < normal release)
                tail_tokens.push(Token::Qualifier(-5, word.to_ascii_lowercase()));
            }
        } else {
            i += 1;
        }
    }

    // Trim trailing zeros from core numeric segments so `1.2` == `1.2.0` (`2.17` vs `2.17.0`)
    while core_nums.last() == Some(&0) && core_nums.len() > 1 {
        core_nums.pop();
    }

    (core_nums, tail_tokens)
}

/// Compares two ecosystem/runtime versions (`a` vs `b`) across SemVer, Maven, Go, PEP 440, and JDK/Node/PHP.
pub fn compare_ecosystem_versions(a: &str, b: &str) -> Ordering {
    let (core_a, tail_a) = tokenize(a);
    let (core_b, tail_b) = tokenize(b);

    let max_core = core_a.len().max(core_b.len());
    for idx in 0..max_core {
        let va = core_a.get(idx).copied().unwrap_or(0);
        let vb = core_b.get(idx).copied().unwrap_or(0);
        match va.cmp(&vb) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }

    // Core numbers match! Now compare qualifier / pre-release / post-release tails:
    // Empty tail = normal GA release (rank 0).
    // Pre-release has negative rank (< 0), post-release (`sp1`, `post1`) has positive rank (> 0).
    match (tail_a.is_empty(), tail_b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => {
            let first_b_rank = match &tail_b[0] {
                Token::Qualifier(r, _) => *r,
                Token::Num(_) => 1, // e.g., `1.2.3-1` patch build > `1.2.3`
            };
            0i32.cmp(&first_b_rank)
        }
        (false, true) => {
            let first_a_rank = match &tail_a[0] {
                Token::Qualifier(r, _) => *r,
                Token::Num(_) => 1,
            };
            first_a_rank.cmp(&0i32)
        }
        (false, false) => {
            let max_t = tail_a.len().max(tail_b.len());
            for idx in 0..max_t {
                match (tail_a.get(idx), tail_b.get(idx)) {
                    (Some(ta), Some(tb)) => {
                        let ord = match (ta, tb) {
                            (Token::Num(na), Token::Num(nb)) => na.cmp(nb),
                            (Token::Qualifier(ra, sa), Token::Qualifier(rb, sb)) => {
                                ra.cmp(rb).then_with(|| sa.cmp(sb))
                            }
                            (Token::Qualifier(ra, _), Token::Num(_)) => {
                                if *ra < 0 {
                                    Ordering::Less
                                } else {
                                    Ordering::Greater
                                }
                            }
                            (Token::Num(_), Token::Qualifier(rb, _)) => {
                                if *rb < 0 {
                                    Ordering::Greater
                                } else {
                                    Ordering::Less
                                }
                            }
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    (None, Some(tb)) => {
                        return match tb {
                            Token::Qualifier(r, _) if *r < 0 => Ordering::Greater,
                            _ => Ordering::Less,
                        };
                    }
                    (Some(ta), None) => {
                        return match ta {
                            Token::Qualifier(r, _) if *r < 0 => Ordering::Less,
                            _ => Ordering::Greater,
                        };
                    }
                    (None, None) => break,
                }
            }
            Ordering::Equal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_go_maven_jdk_pep440_comparisons() {
        // SemVer & pre-releases
        assert_eq!(compare_ecosystem_versions("1.2.3-alpha.1", "1.2.3-beta.1"), Ordering::Less);
        assert_eq!(compare_ecosystem_versions("1.2.3-rc.1", "1.2.3"), Ordering::Less);
        assert_eq!(compare_ecosystem_versions("4.17.20", "4.17.21"), Ordering::Less);

        // Go modules
        assert_eq!(compare_ecosystem_versions("v0.17.0", "v0.23.0"), Ordering::Less);
        assert_eq!(
            compare_ecosystem_versions("v0.0.0-20230101000000-abcdef", "v0.1.0"),
            Ordering::Less
        );

        // Maven / Log4j / Netty
        assert_eq!(compare_ecosystem_versions("2.14.1", "2.17.1"), Ordering::Less);
        assert_eq!(compare_ecosystem_versions("4.1.99.Final", "4.1.99"), Ordering::Equal);
        assert_eq!(compare_ecosystem_versions("5.3.17.RELEASE", "5.3.18"), Ordering::Less);
        assert_eq!(compare_ecosystem_versions("1.2.0-SNAPSHOT", "1.2.0"), Ordering::Less);

        // JDK 8u & 17
        assert_eq!(compare_ecosystem_versions("1.8.0_392", "1.8.0_412"), Ordering::Less);
        assert_eq!(compare_ecosystem_versions("17.0.8", "17.0.11"), Ordering::Less);

        // Python PEP 440 post-release
        assert_eq!(compare_ecosystem_versions("2.1.0", "2.1.0.post1"), Ordering::Less);
    }
}

//! Pure-Rust CVSS v3.0 / v3.1 / v4.0 vector parser, exact FIRST CVSS v3 Base Score calculator,
//! and AI Auto-Exploitability heuristic scorer for cross-verifying conservative vendor verdicts.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedCvss {
    pub version: String,
    pub base_score: f64,
    pub severity: String,
    pub attack_vector: String,       // N, A, L, P
    pub attack_complexity: String,   // L, H
    pub privileges_required: String, // N, L, H
    pub user_interaction: String,    // N, R
    pub scope: String,               // U, C
    pub confidentiality: String,     // H, L, N
    pub integrity: String,           // H, L, N
    pub availability: String,        // H, L, N
}

/// Parses a CVSS v3.0 / v3.1 (or v4.0) vector string such as
/// `"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"` and computes its exact numeric Base Score.
pub fn parse_cvss_vector(vector: &str) -> Option<ParsedCvss> {
    let v = vector.trim();
    if v.is_empty() {
        return None;
    }

    if v.starts_with("CVSS:4.") {
        return parse_cvss_v4_approx(v);
    }

    let rest = v
        .strip_prefix("CVSS:3.1/")
        .map(|s| ("3.1", s))
        .or_else(|| v.strip_prefix("CVSS:3.0/").map(|s| ("3.0", s)))?;
    let (ver, metrics_str) = rest;

    let mut av = "";
    let mut ac = "";
    let mut pr = "";
    let mut ui = "";
    let mut s = "";
    let mut c = "";
    let mut i = "";
    let mut a = "";

    for part in metrics_str.split('/') {
        let Some((k, val)) = part.split_once(':') else {
            continue;
        };
        match k {
            "AV" => av = val,
            "AC" => ac = val,
            "PR" => pr = val,
            "UI" => ui = val,
            "S" => s = val,
            "C" => c = val,
            "I" => i = val,
            "A" => a = val,
            _ => {}
        }
    }

    let av_w = match av {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac_w = match ac {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let scope_changed = match s {
        "C" => true,
        "U" => false,
        _ => return None,
    };
    let pr_w = match (pr, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let ui_w = match ui {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let impact_metric = |m: &str| -> Option<f64> {
        match m {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let c_w = impact_metric(c)?;
    let i_w = impact_metric(i)?;
    let a_w = impact_metric(a)?;

    let iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w));
    let impact = if !scope_changed {
        6.42 * iss
    } else {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    };

    let base_score = if impact <= 0.0 {
        0.0
    } else {
        let exploitability = 8.22 * av_w * ac_w * pr_w * ui_w;
        let raw = if !scope_changed {
            (impact + exploitability).min(10.0)
        } else {
            (1.08 * (impact + exploitability)).min(10.0)
        };
        cvss_roundup(raw)
    };

    Some(ParsedCvss {
        version: ver.to_string(),
        base_score,
        severity: score_to_severity(base_score).to_string(),
        attack_vector: av.to_string(),
        attack_complexity: ac.to_string(),
        privileges_required: pr.to_string(),
        user_interaction: ui.to_string(),
        scope: s.to_string(),
        confidentiality: c.to_string(),
        integrity: i.to_string(),
        availability: a.to_string(),
    })
}

fn parse_cvss_v4_approx(v: &str) -> Option<ParsedCvss> {
    let mut av = "N";
    let mut ac = "L";
    let mut pr = "N";
    let mut ui = "N";
    let mut vc = "N";
    let mut vi = "N";
    let mut va = "N";

    for part in v.split('/').skip(1) {
        if let Some((k, val)) = part.split_once(':') {
            match k {
                "AV" => av = val,
                "AC" => ac = val,
                "PR" => pr = val,
                "UI" => ui = val,
                "VC" => vc = val,
                "VI" => vi = val,
                "VA" => va = val,
                _ => {}
            }
        }
    }
    let ui_v3 = if ui == "N" { "N" } else { "R" };
    let synth = format!(
        "CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:U/C:{}/I:{}/A:{}",
        av, ac, pr, ui_v3, vc, vi, va
    );
    let mut parsed = parse_cvss_vector(&synth)?;
    parsed.version = "4.0".to_string();
    Some(parsed)
}

/// Official FIRST CVSS v3.1 `Roundup` function (smallest 0.1 >= input, integer-scaled to avoid FP drift).
pub fn cvss_roundup(input: f64) -> f64 {
    let int_input = (input * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        (int_input as f64) / 100_000.0
    } else {
        (((int_input / 10_000) + 1) as f64) / 10.0
    }
}

pub fn score_to_severity(score: f64) -> &'static str {
    if score >= 9.0 {
        "Critical"
    } else if score >= 7.0 {
        "Important"
    } else if score >= 4.0 {
        "Moderate"
    } else if score > 0.0 {
        "Low"
    } else {
        "None"
    }
}

/// Evaluates how easily an autonomous AI / LLM exploit agent or automated scanner can weaponize
/// a vulnerability (`0.0..=100.0`), independent of conservative vendor VEX ratings.
pub fn compute_ai_exploitability(
    cvss_score: Option<f64>,
    cvss_vector: &str,
    cwe_csv: &str,
    has_public_poc: bool,
    epss_score: f64,
    is_kev: bool,
) -> (f64, Vec<String>) {
    let mut score = 0.0f64;
    let mut reasons = Vec::new();

    if let Some(parsed) = parse_cvss_vector(cvss_vector) {
        if parsed.attack_vector == "N" {
            score += 22.0;
        } else if parsed.attack_vector == "A" {
            score += 12.0;
        } else if parsed.attack_vector == "L" {
            score += 8.0;
        }
        if parsed.attack_complexity == "L" {
            score += 16.0;
        }
        if parsed.privileges_required == "N" {
            score += 18.0;
        } else if parsed.privileges_required == "L" {
            score += 8.0;
        }
        if parsed.user_interaction == "N" {
            score += 12.0;
        }
        if parsed.confidentiality == "H" || parsed.integrity == "H" {
            score += 8.0;
        }
        if parsed.attack_vector == "N"
            && parsed.attack_complexity == "L"
            && parsed.privileges_required == "N"
            && parsed.user_interaction == "N"
        {
            reasons.push("무인증 원격 제로클릭(AV:N/AC:L/PR:N/UI:N)".to_string());
        }
    } else if let Some(sc) = cvss_score {
        if sc >= 9.0 {
            score += 55.0;
            reasons.push(format!("고위험 CVSS {:.1}", sc));
        } else if sc >= 7.5 {
            score += 40.0;
        } else if sc >= 6.0 {
            score += 22.0;
        }
    }

    // High AI-automation CWE bug classes (deterministic payload synthesis: injection, SSRF, deserialization, path traversal, auth bypass)
    let high_auto_cwes = [
        ("CWE-78", "OS Command Injection"),
        ("CWE-77", "Command Injection"),
        ("CWE-88", "Argument Injection"),
        ("CWE-89", "SQL Injection"),
        ("CWE-94", "Code Injection"),
        ("CWE-502", "Unsafe Deserialization"),
        ("CWE-918", "SSRF"),
        ("CWE-22", "Path Traversal"),
        ("CWE-287", "Auth Bypass"),
        ("CWE-306", "Missing Auth"),
        ("CWE-611", "XXE"),
        ("CWE-1321", "Prototype Pollution"),
        ("CWE-787", "Out-of-bounds Write"),
        ("CWE-416", "Use-After-Free"),
    ];
    for (code, label) in high_auto_cwes {
        if cwe_csv.contains(code) {
            score += 14.0;
            reasons.push(format!("AI 자동 익스플로잇 적합 유형({}: {})", code, label));
            break;
        }
    }

    if has_public_poc {
        score += 15.0;
        reasons.push("공개 익스플로잇/PoC 레퍼런스 존재".to_string());
    }
    if epss_score >= 0.50 {
        score += 18.0;
        reasons.push(format!("EPSS 상위 위험({:.1}%)", epss_score * 100.0));
    } else if epss_score >= 0.10 {
        score += 11.0;
        reasons.push(format!("EPSS 주의({:.1}%)", epss_score * 100.0));
    }
    if is_kev {
        score += 22.0;
        reasons.push("CISA KEV 실전 악용 확인".to_string());
    }

    let capped = (score.min(100.0) * 10.0).round() / 10.0;
    (capped, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cvss_v31_exact_calculation_and_ai_exploitability() {
        let log4shell =
            parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").unwrap();
        assert_eq!(log4shell.base_score, 10.0);
        assert_eq!(log4shell.severity, "Critical");

        let spring4shell =
            parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
        assert_eq!(spring4shell.base_score, 9.8);

        let rapid_reset =
            parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H").unwrap();
        assert_eq!(rapid_reset.base_score, 7.5);

        let (ai_score, reasons) = compute_ai_exploitability(
            Some(9.8),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CWE-78",
            true,
            0.65,
            false,
        );
        assert!(ai_score >= 85.0, "expected >=85, got {}", ai_score);
        assert!(!reasons.is_empty());
    }
}

//! FIRST CVSS v3.1 Appendix A. Input is a score in the closed interval 0..=10.
pub fn cvss_roundup(input: f64) -> Option<f64> {
    if !(0.0..=10.0).contains(&input) {
        return None;
    }
    let scaled = (input * 100_000.0).round() as u32;
    Some(f64::from(scaled.div_ceil(10_000)) / 10.0)
}

/// Parse the eight base metrics of a FIRST v3.0 or v3.1 vector.
pub fn base_score(vector: &str) -> anyhow::Result<f64> {
    use anyhow::{ensure, Context};
    use std::collections::BTreeSet;

    ensure!(vector.len() <= 256, "oversized CVSS vector");
    let mut parts = vector.split('/');
    let mut base_vector = parts.next().context("missing CVSS version")?.to_string();
    let mut seen = BTreeSet::new();
    for component in parts {
        let (name, value) = component
            .split_once(':')
            .context("invalid CVSS component")?;
        ensure!(seen.insert(name), "duplicate CVSS metric");
        let optional_values = match name {
            "E" => "XUPFH",
            "RL" => "XOTWU",
            "RC" => "XURC",
            "MPR" => "XNLH",
            "CR" | "IR" | "AR" => "XLMH",
            "MAV" => "XNALP",
            "MAC" => "XLH",
            "MUI" => "XNR",
            "MS" => "XUC",
            "MC" | "MI" | "MA" => "XNLH",
            "AV" | "AC" | "PR" | "UI" | "S" | "C" | "I" | "A" => {
                base_vector.push('/');
                base_vector.push_str(component);
                continue;
            }
            _ => anyhow::bail!("unknown CVSS metric"),
        };
        ensure!(
            value.len() == 1 && optional_values.contains(value),
            "invalid optional CVSS metric"
        );
    }
    let base: cvss::v3::Base = base_vector.parse()?;
    ensure!(base.metrics().count() == 8, "missing base metric");
    Ok(base.score().value())
}

//! FIRST CVSS v3.1 Appendix A. Input is a score in the closed interval 0..=10.
pub fn cvss_roundup(input: f64) -> Option<f64> {
    if !(0.0..=10.0).contains(&input) {
        return None;
    }
    let scaled = (input * 100_000.0).round() as u32;
    Some(f64::from(scaled.div_ceil(10_000)) / 10.0)
}

use std::cmp::Ordering;

/// Compares two RPM Epoch:Version-Release tuples using standard rpmvercmp semantics.
pub fn compare_evr(
    epoch_a: &str,
    ver_a: &str,
    rel_a: &str,
    epoch_b: &str,
    ver_b: &str,
    rel_b: &str,
) -> Ordering {
    let ea = parse_epoch(epoch_a);
    let eb = parse_epoch(epoch_b);
    match ea.cmp(&eb) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match compare_segments(ver_a, ver_b) {
        Ordering::Equal => compare_segments(rel_a, rel_b),
        ord => ord,
    }
}

fn parse_epoch(e: &str) -> u64 {
    let s = e.trim();
    if s.is_empty() || s == "(none)" {
        return 0;
    }
    s.parse::<u64>().unwrap_or(0)
}

/// Standard RPM rpmvercmp implementation.
pub fn compare_segments(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    let (na, nb) = (ab.len(), bb.len());

    while i < na || j < nb {
        while i < na && !ab[i].is_ascii_alphanumeric() && ab[i] != b'~' && ab[i] != b'^' {
            i += 1;
        }
        while j < nb && !bb[j].is_ascii_alphanumeric() && bb[j] != b'~' && bb[j] != b'^' {
            j += 1;
        }

        // Tilde (~) sorts older than anything
        if (i < na && ab[i] == b'~') || (j < nb && bb[j] == b'~') {
            if i >= na || ab[i] != b'~' {
                return Ordering::Greater;
            }
            if j >= nb || bb[j] != b'~' {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        // Caret (^) sorts newer than end-of-string, older than regular segment
        if (i < na && ab[i] == b'^') || (j < nb && bb[j] == b'^') {
            if i >= na {
                return Ordering::Less;
            }
            if j >= nb {
                return Ordering::Greater;
            }
            if ab[i] != b'^' {
                return Ordering::Greater;
            }
            if bb[j] != b'^' {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        if i >= na || j >= nb {
            break;
        }

        let num_a = ab[i].is_ascii_digit();
        let num_b = bb[j].is_ascii_digit();

        let start_a = i;
        if num_a {
            while i < na && ab[i].is_ascii_digit() {
                i += 1;
            }
        } else {
            while i < na && ab[i].is_ascii_alphabetic() {
                i += 1;
            }
        }

        let start_b = j;
        if num_b {
            while j < nb && bb[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while j < nb && bb[j].is_ascii_alphabetic() {
                j += 1;
            }
        }

        if num_a && !num_b {
            return Ordering::Greater;
        }
        if !num_a && num_b {
            return Ordering::Less;
        }

        let mut seg_a = &ab[start_a..i];
        let mut seg_b = &bb[start_b..j];

        if num_a {
            while !seg_a.is_empty() && seg_a[0] == b'0' {
                seg_a = &seg_a[1..];
            }
            while !seg_b.is_empty() && seg_b[0] == b'0' {
                seg_b = &seg_b[1..];
            }
            match seg_a.len().cmp(&seg_b.len()) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }

        match seg_a.cmp(seg_b) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    if i >= na && j >= nb {
        Ordering::Equal
    } else if i >= na {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evr_compare() {
        assert_eq!(
            compare_evr("1", "3.0.7", "17.el9_2", "1", "3.0.7", "27.el9_4"),
            Ordering::Less
        );
        assert_eq!(
            compare_evr("0", "8.7p1", "34.el9", "0", "8.7p1", "38.el9_4.1"),
            Ordering::Less
        );
        assert_eq!(
            compare_evr("1", "1.22.1", "5.el9_4", "1", "1.22.1", "5.el9_4"),
            Ordering::Equal
        );
    }
}

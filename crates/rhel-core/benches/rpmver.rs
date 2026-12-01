// VER-06: both inputs are allocated before the timed comparison.
use rhel_core::rpmver::rpmvercmp;
use std::{cmp::Ordering, hint::black_box, time::Instant};

fn main() {
    for size in [4096, 16384, 65536] {
        let a = "1a".repeat(size / 2);
        let mut b = a.clone();
        b.pop();
        b.push('b');
        let mut samples = Vec::new();
        for _ in 0..51 {
            let then = Instant::now();
            let order = rpmvercmp(black_box(&a), black_box(&b));
            samples.push(then.elapsed());
            assert_eq!(order, Ordering::Less);
        }
        samples.sort();
        let median = samples[samples.len() / 2];
        println!("{size} bytes per input: median {median:?}");
        if size == 65536 && !std::env::args().any(|a| a == "--samples-only") {
            assert!(median.as_micros() <= 1000);
        }
    }
}

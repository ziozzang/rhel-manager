#[allow(dead_code, unused_imports)]
#[path = "../../crates/rhel-core/src/rpmver.rs"]
mod rpmver;
use std::io::{self, BufRead};
fn main() -> io::Result<()> {
    let mut rows = Vec::new();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let fields: Vec<_> = line.split('|').map(str::to_owned).collect();
        let row: [String; 4] = fields.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
        rows.push(row);
    }
    rows.sort_by(|[an, ae, av, ar], [bn, be, bv, br]| {
        an.cmp(bn)
            .then_with(|| rpmver::compare_evr(ae, av, ar, be, bv, br))
    });
    for row in rows {
        println!("{}", row.join("|"));
    }
    Ok(())
}

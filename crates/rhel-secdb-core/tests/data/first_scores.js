// Regenerate first_scores.tsv with the two FIRST calculators passed on the command line.
const fs = require("node:fs");
const vm = require("node:vm");
for (const [index, version] of ["3.0", "3.1"].entries()) {
    const context = vm.createContext({});
    vm.runInContext(fs.readFileSync(process.argv[index + 2], "utf8"), context);
    const calculator = context.CVSS31 || context.CVSS;
    const groups = ["AV:NALP", "AC:LH", "PR:NLH", "UI:NR", "S:UC", "C:NLH", "I:NLH", "A:NLH"];
    let vectors = ["CVSS:" + version];
    for (const group of groups) {
        const [metric, values] = group.split(":");
        vectors = vectors.flatMap(prefix => [...values].map(v => prefix + "/" + metric + ":" + v));
    }
    // Sample the entire ordered grid at a coprime stride, including both endpoints.
    for (const vector of vectors.filter((_, i) => i % 41 === 0 || i === vectors.length - 1)) {
        const result = calculator.calculateCVSSFromVector(vector);
        if (!result.success) throw new Error(vector);
        console.log(vector + "\t" + result.baseMetricScore);
    }
}

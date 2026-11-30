use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use rhel_core::model::{
    DependencyGraph, Finding, GraphEdge, GraphNode, HostScan, ImpactAnalysis, InstalledPackage,
    ScanSummary,
};

/// Builds a directed dependency graph where edge (from -> to) means `from` requires `to`.
pub fn build_dependency_graph(scan: &HostScan, summary: &ScanSummary) -> DependencyGraph {
    let mut providers: HashMap<String, String> = HashMap::new();
    for p in &scan.packages {
        providers.insert(p.name.clone(), p.name.clone());
        for prov in &p.provides {
            let cap = normalize_cap(prov);
            if !cap.is_empty() {
                providers.entry(cap).or_insert_with(|| p.name.clone());
            }
        }
    }

    let mut pkg_findings: HashMap<&str, Vec<&Finding>> = HashMap::new();
    for f in &summary.findings {
        pkg_findings.entry(f.package_name.as_str()).or_default().push(f);
    }

    let mut pkg_services: HashMap<&str, BTreeSet<String>> = HashMap::new();
    for svc in &scan.services {
        for pn in &svc.packages {
            pkg_services
                .entry(pn.as_str())
                .or_default()
                .insert(svc.unit.clone());
        }
    }

    let mut direct_deps: HashMap<String, BTreeMap<String, String>> = HashMap::new();
    let mut reverse_deps: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut edges = Vec::new();

    for p in &scan.packages {
        let entry = direct_deps.entry(p.name.clone()).or_default();
        for req in &p.requires {
            let cap = normalize_cap(req);
            if cap.is_empty() || cap.starts_with("rpmlib(") {
                continue;
            }
            if let Some(target) = providers.get(&cap) {
                if target != &p.name && !entry.contains_key(target) {
                    entry.insert(target.clone(), cap.clone());
                    reverse_deps
                        .entry(target.clone())
                        .or_default()
                        .insert(p.name.clone());
                    edges.push(GraphEdge {
                        from: p.name.clone(),
                        to: target.clone(),
                        capability: cap,
                    });
                }
            }
        }
    }

    let layers = compute_layers(&scan.packages, &direct_deps);

    let mut nodes = Vec::with_capacity(scan.packages.len());
    for p in &scan.packages {
        let findings = pkg_findings.get(p.name.as_str());
        let mut sev = "Safe".to_string();
        let mut has_kev = false;
        let mut max_cvss = 0.0f64;
        let mut fixed_evr = String::new();
        let mut adv_count = 0usize;

        if let Some(list) = findings {
            adv_count = list.len();
            for f in list {
                if f.has_kev {
                    has_kev = true;
                }
                if f.max_cvss > max_cvss {
                    max_cvss = f.max_cvss;
                }
                if fixed_evr.is_empty() {
                    fixed_evr = f.fixed_evr.clone();
                }
                sev = highest_severity(&sev, &f.severity, f.has_kev).to_string();
            }
        }

        let d_list: Vec<String> = direct_deps
            .get(&p.name)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let r_list: Vec<String> = reverse_deps
            .get(&p.name)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let svcs: Vec<String> = pkg_services
            .get(p.name.as_str())
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();

        nodes.push(GraphNode {
            id: p.name.clone(),
            name: p.name.clone(),
            evr: p.evr(),
            fixed_evr,
            severity: sev,
            has_kev,
            max_cvss,
            advisory_count: adv_count,
            direct_deps: d_list,
            reverse_deps: r_list,
            impacted_services: svcs,
            layer: *layers.get(&p.name).unwrap_or(&0),
        });
    }

    nodes.sort_by(|a, b| a.layer.cmp(&b.layer).then_with(|| a.name.cmp(&b.name)));
    edges.sort_by(|a, b| a.from.cmp(&b.from).then_with(|| a.to.cmp(&b.to)));

    DependencyGraph {
        scan_id: scan.scan_id.clone(),
        nodes,
        edges,
    }
}

/// Calculates blast radius (required deps, reverse dependents, impacted services, upgrade order).
pub fn analyze_impact(
    g: &DependencyGraph,
    scan: &HostScan,
    targets: &[String],
) -> ImpactAnalysis {
    let node_map: HashMap<&str, &GraphNode> = g.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut target_set = BTreeSet::new();
    for t in targets {
        if node_map.contains_key(t.as_str()) {
            target_set.insert(t.clone());
        }
    }

    // 1. Downstream dependencies (required by targets)
    let mut req_set = BTreeSet::new();
    let mut queue: VecDeque<String> = target_set.iter().cloned().collect();
    while let Some(curr) = queue.pop_front() {
        if let Some(n) = node_map.get(curr.as_str()) {
            for dep in &n.direct_deps {
                if !target_set.contains(dep) && req_set.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }

    // 2. Upstream reverse dependents (blast radius)
    let mut rev_set = BTreeSet::new();
    let mut rev_queue: VecDeque<String> = target_set.iter().cloned().collect();
    while let Some(curr) = rev_queue.pop_front() {
        if let Some(n) = node_map.get(curr.as_str()) {
            for rdep in &n.reverse_deps {
                if !target_set.contains(rdep) && rev_set.insert(rdep.clone()) {
                    rev_queue.push_back(rdep.clone());
                }
            }
        }
    }

    // 3. Impacted systemd services
    let mut svc_set = BTreeSet::new();
    for svc in &scan.services {
        if svc
            .packages
            .iter()
            .any(|p| target_set.contains(p) || rev_set.contains(p))
        {
            svc_set.insert(svc.unit.clone());
        }
    }

    // 4. Topological install order (base dependencies first)
    let mut sub_nodes = BTreeSet::new();
    for p in &target_set {
        sub_nodes.insert(p.clone());
    }
    for p in &req_set {
        sub_nodes.insert(p.clone());
    }
    let upgrade_order = topo_order(&sub_nodes, &node_map);

    let target_packages: Vec<String> = target_set.into_iter().collect();
    let required_upgrades: Vec<String> = req_set.into_iter().collect();
    let reverse_dependents: Vec<String> = rev_set.into_iter().collect();
    let impacted_services: Vec<String> = svc_set.into_iter().collect();

    let risk_level = if impacted_services.len() >= 3 || reverse_dependents.len() >= 5 {
        "High"
    } else if !impacted_services.is_empty() || reverse_dependents.len() >= 2 {
        "Medium"
    } else {
        "Low"
    }
    .to_string();

    let summary = format!(
        "대상 {}개 패키지 업그레이드 시 하위 의존 패키지 {}개 검토, 상위 역의존(영향) 패키지 {}개, 재시작 검토 대상 서비스 {}개",
        target_packages.len(),
        required_upgrades.len(),
        reverse_dependents.len(),
        impacted_services.len()
    );

    ImpactAnalysis {
        target_packages,
        required_upgrades,
        reverse_dependents,
        impacted_services,
        upgrade_order,
        risk_level,
        summary,
    }
}

fn compute_layers(
    pkgs: &[InstalledPackage],
    direct_deps: &HashMap<String, BTreeMap<String, String>>,
) -> HashMap<String, usize> {
    let mut layers = HashMap::new();
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();

    fn dfs(
        name: &str,
        direct_deps: &HashMap<String, BTreeMap<String, String>>,
        layers: &mut HashMap<String, usize>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> usize {
        if visited.contains(name) {
            return *layers.get(name).unwrap_or(&0);
        }
        if visiting.contains(name) {
            return 0;
        }
        visiting.insert(name.to_string());
        let mut max_dep: Option<usize> = None;
        if let Some(deps) = direct_deps.get(name) {
            for dep in deps.keys() {
                let l = dfs(dep, direct_deps, layers, visiting, visited);
                max_dep = Some(max_dep.map_or(l, |m| m.max(l)));
            }
        }
        visiting.remove(name);
        visited.insert(name.to_string());
        let layer = max_dep.map_or(0, |m| m + 1);
        layers.insert(name.to_string(), layer);
        layer
    }

    for p in pkgs {
        dfs(&p.name, direct_deps, &mut layers, &mut visiting, &mut visited);
    }
    layers
}

fn topo_order(sub_nodes: &BTreeSet<String>, node_map: &HashMap<&str, &GraphNode>) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut order = Vec::new();

    fn visit(
        id: &str,
        sub_nodes: &BTreeSet<String>,
        node_map: &HashMap<&str, &GraphNode>,
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if visited.contains(id) || visiting.contains(id) {
            return;
        }
        visiting.insert(id.to_string());
        if let Some(n) = node_map.get(id) {
            for dep in &n.direct_deps {
                if sub_nodes.contains(dep) {
                    visit(dep, sub_nodes, node_map, visited, visiting, order);
                }
            }
        }
        visiting.remove(id);
        visited.insert(id.to_string());
        order.push(id.to_string());
    }

    for k in sub_nodes {
        visit(k, sub_nodes, node_map, &mut visited, &mut visiting, &mut order);
    }
    order
}

fn normalize_cap(cap: &str) -> String {
    let s = cap.trim();
    for sep in [" >=", " <=", " =", " >", " <"] {
        if let Some(idx) = s.find(sep) {
            return s[..idx].trim().to_string();
        }
    }
    s.to_string()
}

fn highest_severity<'a>(current: &'a str, next: &'a str, has_kev: bool) -> &'a str {
    if has_kev {
        return "KEV";
    }
    let rank = |s: &str| match s {
        "KEV" => 5,
        "Critical" => 4,
        "Important" => 3,
        "Moderate" => 2,
        "Low" => 1,
        _ => 0,
    };
    if rank(next) > rank(current) {
        next
    } else {
        current
    }
}

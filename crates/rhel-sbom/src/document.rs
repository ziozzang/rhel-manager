use crate::{
    identity::{coordinates, identifier, license, Coordinates},
    relations, Artifact, Error, Format, Inventory, Options, Rpm, Target,
};
use jiff::{tz::Offset, Timestamp};
use packageurl::PackageUrl;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const TOOL: &str = concat!("Tool: rhel-manager-", env!("CARGO_PKG_VERSION"));
const UNKNOWN: &str = "NOASSERTION";

fn timestamp(time: Timestamp) -> String {
    format!("{time:.0}")
}

type Object = serde_json::Map<String, Value>;

fn object<const N: usize>(entries: [(&str, Value); N]) -> Object {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

fn spdx_package(id: &str, name: &str) -> Object {
    object([
        ("SPDXID", json!(id)),
        ("name", json!(name)),
        ("downloadLocation", json!(UNKNOWN)),
        ("filesAnalyzed", json!(false)),
        ("licenseDeclared", json!(UNKNOWN)),
        ("licenseConcluded", json!(UNKNOWN)),
        ("copyrightText", json!(UNKNOWN)),
    ])
}

fn reference(category: &str, kind: &str, value: &str) -> Value {
    json!({"referenceCategory":category,"referenceType":kind,"referenceLocator":value})
}

fn property(name: &str, value: &str) -> Value {
    json!({"name":name,"value":value})
}

fn rpm_entry(
    inv: &Inventory,
    rpm: &Rpm,
    id: &str,
    coord: &Coordinates,
    format: Format,
    options: Options,
) -> Result<Value, Error> {
    let p = &rpm.package;
    let raw = rpm.license.as_deref();
    let declared = raw.and_then(license);
    let runtime = rpm
        .runtime
        .as_ref()
        .filter(|_| !options.no_runtime)
        .map(serde_json::to_string)
        .transpose()?;
    match format {
        Format::SpdxJson | Format::SyftSpdxJson => {
            let mut package = spdx_package(id, &p.name);
            package.insert("versionInfo".into(), json!(coord.version));
            let rpmdb_abs = if inv.rpmdb_path.starts_with('/') || inv.rpmdb_path.is_empty() {
                inv.rpmdb_path.clone()
            } else {
                format!("/{}", inv.rpmdb_path)
            };
            package.insert(
                "sourceInfo".into(),
                json!(format!("acquired package info from RPM DB: {rpmdb_abs}")),
            );
            let supplier = rpm
                .vendor
                .as_ref()
                .map_or_else(|| UNKNOWN.to_string(), |v| format!("Organization: {v}"));
            package.insert("supplier".into(), json!(supplier));
            package.insert("originator".into(), json!(supplier));
            if let Some(expression) = declared {
                package.insert("licenseDeclared".into(), json!(expression));
            } else if let Some(original) = raw {
                package.insert("comment".into(), json!(format!("RPM License: {original}")));
            }
            package.insert(
                "externalRefs".into(),
                coord
                    .refs
                    .iter()
                    .map(|s| reference("PACKAGE-MANAGER", "purl", s))
                    .chain(
                        rpm.cpes
                            .iter()
                            .map(|s| reference("SECURITY", "cpe23Type", s)),
                    )
                    .collect(),
            );
            if let Some(data) = runtime {
                package.insert(
                    "annotations".into(),
                    json!([{"annotator":TOOL,"annotationDate":timestamp(inv.captured_at),
                  "annotationType":"OTHER","comment":format!("rhel-manager:runtime {data}")}]),
                );
            }
            Ok(Value::Object(package))
        }
        Format::CyclonedxJson => {
            let mut component = object([
                ("type", json!("library")),
                ("bom-ref", json!(id)),
                ("name", json!(p.name)),
                ("version", json!(coord.version)),
            ]);
            if let Some(primary) = coord.refs.first() {
                component.insert("purl".into(), json!(primary));
            }
            let mut properties: Vec<_> = coord
                .refs
                .iter()
                .skip(1)
                .map(|s| property("rhel-manager:purl", s))
                .collect();
            if let Some(vendor) = &rpm.vendor {
                component.insert("supplier".into(), json!({"name":vendor}));
            }
            if let Some(cpe) = rpm.cpes.first() {
                component.insert("cpe".into(), json!(cpe));
            }
            if let Some(expression) = declared {
                component.insert("licenses".into(), json!([{"expression":expression}]));
            } else if let Some(original) = raw {
                properties.push(property("rhel-manager:rpm:license", original));
            }
            if let Some(data) = runtime {
                properties.push(property("rhel-manager:runtime", &data));
            }
            if !properties.is_empty() {
                component.insert("properties".into(), json!(properties));
            }
            Ok(Value::Object(component))
        }
    }
}

fn relation(from: &str, kind: &str, to: &str) -> Value {
    json!({"spdxElementId":from,"relationshipType":kind,"relatedSpdxElement":to})
}

struct Contents {
    format: Format,
    ids: BTreeSet<String>,
    packages: BTreeMap<String, Value>,
    contains: BTreeSet<(String, String)>,
}

impl Contents {
    fn register(&mut self, id: &str, parent: &str) -> Result<(), Error> {
        if !self.ids.insert(id.to_owned()) {
            return Err(Error::Invalid {
                field: "component identity",
                item: id.into(),
                reason: "duplicate in inventory",
            });
        }
        self.contains.insert((parent.into(), id.into()));
        Ok(())
    }

    fn artifacts(
        &mut self,
        parent: &str,
        artifacts: &[Artifact],
        depth: usize,
    ) -> Result<Vec<Value>, Error> {
        let mut siblings = BTreeMap::new();
        for artifact in artifacts {
            if depth > 32 {
                return Err(Error::Invalid {
                    field: "artifact nesting",
                    item: artifact.purl.clone(),
                    reason: "more than 32 levels",
                });
            }
            let url: PackageUrl = artifact.purl.parse().map_err(|source| Error::Purl {
                item: artifact.purl.clone(),
                source,
            })?;
            let canonical = url.to_string();
            let id = identifier("Artifact", url.name(), &format!("{parent}/{canonical}"));
            self.register(&id, parent)?;
            let children = self.artifacts(&id, &artifact.children, depth + 1)?;
            match self.format {
                Format::SpdxJson | Format::SyftSpdxJson => {
                    let mut p = spdx_package(&id, url.name());
                    if let Some(version) = url.version() {
                        p.insert("versionInfo".into(), json!(version));
                    }
                    p.insert(
                        "externalRefs".into(),
                        json!([reference("PACKAGE-MANAGER", "purl", &canonical)]),
                    );
                    self.packages.insert(id, Value::Object(p));
                }
                Format::CyclonedxJson => {
                    let mut p = object([
                        ("type", json!("library")),
                        ("bom-ref", json!(id)),
                        ("name", json!(url.name())),
                        ("purl", json!(canonical)),
                    ]);
                    if let Some(version) = url.version() {
                        p.insert("version".into(), json!(version));
                    }
                    if !children.is_empty() {
                        p.insert("components".into(), json!(children));
                    }
                    siblings.insert(id, Value::Object(p));
                }
            }
        }
        Ok(siblings.into_values().collect())
    }
}

pub(crate) fn encode(
    inv: &Inventory,
    format: Format,
    options: Options,
    generated_at: Timestamp,
    generation_id: Uuid,
) -> Result<Vec<u8>, Error> {
    for (field, date) in [
        ("capture time", inv.captured_at),
        ("generation time", generated_at),
    ] {
        if !(0..=9999).contains(&Offset::UTC.to_datetime(date).year()) {
            return Err(Error::Invalid {
                field,
                item: date.to_string(),
                reason: "expected a four-digit UTC year",
            });
        }
    }
    let (kind, name) = match &inv.target {
        Target::Host(name) => ("Host", name),
        Target::ImageDigest(digest) => {
            if !digest.strip_prefix("sha256:").is_some_and(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }) {
                return Err(Error::Invalid {
                    field: "image digest",
                    item: digest.clone(),
                    reason: "expected sha256 and 64 lowercase hexadecimal digits",
                });
            }
            ("Image", digest)
        }
    };
    if name.is_empty() {
        return Err(Error::Invalid {
            field: "target",
            item: kind.into(),
            reason: "missing identity",
        });
    }
    let root = identifier(kind, name, name);
    let mut contents = Contents {
        format,
        ids: BTreeSet::new(),
        packages: BTreeMap::new(),
        contains: BTreeSet::new(),
    };
    // SBOM-05: Trivy reads the OS family/version from an OS component
    // and follows its edges to discover installed packages.
    let family = match inv.distro.as_str() {
        "rhel" => "redhat",
        "almalinux" => "alma",
        other => other,
    };
    let os_id = (!family.is_empty()).then(|| identifier("OperatingSystem", family, &root));
    if let Some(id) = &os_id {
        contents.register(id, &root)?;
        let os = match format {
            Format::SpdxJson | Format::SyftSpdxJson => {
                let mut os = spdx_package(id, family);
                os.insert("versionInfo".into(), json!(inv.distro_version));
                Value::Object(os)
            }
            Format::CyclonedxJson => json!({"type":"operating-system","bom-ref":id,
                                             "name":family,"version":inv.distro_version}),
        };
        contents.packages.insert(id.clone(), os);
    }
    let mut rpm_ids = Vec::new();
    for rpm in &inv.packages {
        let coord = coordinates(inv, rpm, options.purl_style)?;
        let id = identifier("RPM", &rpm.package.name, &coord.syft);
        contents.register(&id, &root)?;
        if let Some(os) = &os_id {
            contents.contains.insert((os.clone(), id.clone()));
        }
        contents.packages.insert(
            id.clone(),
            rpm_entry(inv, rpm, &id, &coord, format, options)?,
        );
        rpm_ids.push((id, rpm));
    }
    let artifacts = contents.artifacts(&root, &inv.artifacts, 1)?;
    let packages: Vec<_> = rpm_ids
        .iter()
        .map(|(id, rpm)| (id.as_str(), *rpm))
        .collect();
    let deps = relations::dependencies(&packages);
    let gaps = (!inv.coverage_gaps.is_empty())
        .then(|| serde_json::to_string(&inv.coverage_gaps))
        .transpose()?;
    let output = match format {
        Format::SpdxJson | Format::SyftSpdxJson => {
            let mut creation = object([
                ("created", json!(timestamp(generated_at))),
                ("creators", json!([TOOL])),
            ]);
            if let Some(gaps) = gaps {
                creation.insert(
                    "comment".into(),
                    json!(format!("Partial collection: {gaps}")),
                );
            }
            let mut root_package = spdx_package(&root, name);
            root_package.insert(
                "primaryPackagePurpose".into(),
                json!(if kind == "Host" {
                    "DEVICE"
                } else {
                    "CONTAINER"
                }),
            );
            contents
                .packages
                .insert(root.clone(), Value::Object(root_package));
            let mut relationships = vec![relation("SPDXRef-DOCUMENT", "DESCRIBES", &root)];
            relationships.extend(
                contents
                    .contains
                    .iter()
                    .map(|(a, b)| relation(a, "CONTAINS", b)),
            );
            for (from, tos) in deps {
                relationships.extend(tos.iter().map(|to| relation(from, "DEPENDS_ON", to)));
            }
            json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":name,
                   "documentNamespace":format!("https://github.com/ziozzang/rhel-manager/spdxdocs/{generation_id}-{root}"),
                   "creationInfo":creation,"packages":contents.packages.into_values().collect::<Vec<_>>(),"relationships":relationships})
        }
        Format::CyclonedxJson => {
            let component_type = if kind == "Host" {
                "platform"
            } else {
                "container"
            };
            let mut metadata = object([
                ("timestamp", json!(timestamp(inv.captured_at))),
                (
                    "component",
                    json!({"type":component_type,"name":name,"bom-ref":root}),
                ),
            ]);
            if let Some(gaps) = gaps {
                metadata.insert(
                    "properties".into(),
                    json!([property("rhel-manager:coverage:partial", &gaps)]),
                );
            }
            let mut dependencies: Vec<_> = deps
                .iter()
                .map(|(id, tos)| json!({"ref":id,"dependsOn":tos}))
                .collect();
            if let Some(os) = &os_id {
                dependencies.push(json!({"ref":os,"dependsOn":deps.keys().collect::<Vec<_>>()}));
                dependencies.push(json!({"ref":root,"dependsOn":[os]}));
            } else {
                dependencies.push(json!({"ref":root,"dependsOn":deps.keys().collect::<Vec<_>>()}));
            }
            let components: Vec<_> = contents.packages.into_values().chain(artifacts).collect();
            json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":metadata,
                   "components":components,"dependencies":dependencies})
        }
    };
    Ok(serde_json::to_vec(&output)?)
}

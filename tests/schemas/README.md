The offline SBOM tests compile the official schemas with format validation enabled.
The validator has no HTTP or file resolver. Its registry contains the two local
references used by CycloneDX.

| Files | Upstream release and immutable source |
| --- | --- |
| spdx-2.3.schema.json | [SPDX 2.3](https://github.com/spdx/spdx-spec/blob/aadf3b0b8dbbabdb4d880b0fc714255fea436ff7/schemas/spdx-schema.json) |
| bom-1.6.schema.json, spdx.schema.json, jsf-0.82.schema.json | [CycloneDX 1.6.2 schema directory](https://github.com/CycloneDX/specification/tree/e833d732337dd33aceb45ff1991f896796f1e5e7/schema) |

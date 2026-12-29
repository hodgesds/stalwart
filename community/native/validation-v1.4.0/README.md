# Fresh Stalwart v1.4.0 validation

The local rebase passed 66 native tests: [37 integration/directory checks](build/OWNED_INTEGRATION.json)
and [29 unique storage checks](../STORE_V1_4_VALIDATION.json). Selected strict
Clippy passed. The actual debug server passed 21 directory/quota/SCIM, recovery
and console/history [API groups](api/REPORT.json), plus 10 certificate/SMTP groups
recorded in the [companion review](../../security-review/v1.4.0-20261228/READINESS.json).
Four additional real bridge/consumer-API groups passed; the application-specific
receipt remains in the consumer repository and its hash is recorded there.

`FINAL_SOURCE_COMPARISON.json` confirms the final native inputs equal all tested
build inputs, including embedded assets. `scope.json` compares protected source
against upstream v1.4.0. `MANIFEST.json` hashes these receipts and the storage
evidence; the companion review has its own separately verified manifest.
Raw Cargo logs retain their original bytes, including terminal blank lines.
Narrow `.gitattributes` rules disable whitespace checking only for these recorded
log paths; source formatting and strict compiler/lint checks remain in effect.

See [the rebase record](../../REBASE_V1_4_0.md) for exact binary identities,
dependency qualifications, source adaptations and remaining release gates.
This is Linux debug/fresh-store compatibility evidence. Optimized release,
production sizing/staging and existing v1.3.2 data upgrades remain unvalidated.

# Fresh v1.4.0 native build validation

These receipts describe the local Community build rebased onto upstream v1.4.0 (`8bfeff87acb50e58a4a101fc65802dee424736d6`). The source checkpoint was `b64b5c27f88972d7aa31a06a78d3d067ff764e20` plus the exact working-tree overlay listed in `OWNED_INTEGRATION.json` (authentication lookup correction, shared SMTP private-file reader and storage test adjustment). The input manifests preserve those exact dirty source bytes; they do not claim the checkpoint commit alone produced the binaries.

Rust 1.100.0 was selected because the preserved upstream dependency lock requires it. The global toolchain default was not changed. The server, storage and integration commands disable default features and explicitly select the Community storage graph. The standalone utils helper test has no default feature set. No Enterprise licensing gate was enabled or removed.

`source-inputs-before.json` and `source-inputs-after.json` contain 2,940 Rust/Cargo inputs. `package-files-before.json` and `package-files-after.json` also include all 2,952 tracked crate files, including embedded web assets. `source-comparison.json` records that both sets matched across the successful build. SHA-256 values identify bytes for ordinary build provenance; they do not establish a security or licensing opinion.

The integration tests cover recovery, the native operations console and Origin validation, and SMTP attribution. Separate checks cover directory authority selection, private-file behavior, directory routing/replicas and strict selected Clippy. `OWNED_INTEGRATION.json` records their final exact commands and statuses. The raw logs contain Cargo output only; private fixture configurations and server/process logs are excluded.

The server uses the dev profile (`unoptimized + debuginfo`). These are fresh v1.4.0 compilation/unit receipts, not optimized throughput or capacity evidence. Actual disposable native API/restart rehearsals are recorded separately by the integrator under `../api/`. This is a scoped local validation, not a complete external audit of Stalwart or an upstream submission.

Final result: **37 tests passed**, strict selected Clippy passed, and the Community debug server and fixture compiled successfully. Formatting, whitespace and protected-scope checks passed. Both source sets still matched after the directory and Clippy checks.

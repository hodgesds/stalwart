# Fresh native v1.4.0 API rehearsals

All 21 acceptance groups passed on the exact debug server and fixture identified
in `REPORT.json`: 10 directory/SCIM/quota lifecycle checks, 5 retained-mail
recovery checks and 6 operations-console/history checks. Each suite created
private disposable SQLite stores and synthetic accounts on literal loopback.
No production store, external mail or external service was used.

The report records the actual commands, SHA-256 identities of every executable
and harness, and their equality before and after execution. The JSON-only logs
are the original safe outputs of the existing native runners. Server build and
source-input provenance live in `../build/`. These are fresh-store compatibility
rehearsals, not an in-place upgrade of an existing v1.3.2 store or capsule set.

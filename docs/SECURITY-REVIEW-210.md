# Internal security review of 2.1.0

Reviewed on 20 December 2026 before publication. The review covered changes since 2.0.2 in the public entry points, WASM packaging, workers, provider clients and release automation. It included source inspection, targeted regression tests, comparisons with independent implementations and checks on temporary installations of both distributions. No standard algorithm, key format or Bitcoin draft revision changed during the review.

## Findings and regression coverage

| Area | Finding | Correction and check |
| --- | --- | --- |
| Key custody | A provider could close an active session during a pending operation. Later adapter edits could change the operations available to a client. | Bind methods when creating a client. Revoke a handle immediately on destruction, then wait for active operations to settle before closing the session. Tests cover delayed, rejected and overlapping operations. |
| Provider outputs | An adapter could return overlapping secret and public buffers or inconsistent output lengths. The Node adapter also needed explicit algorithm and key-type checks. | Copy public outputs, reject overlapping KEM results, clear rejected secret buffers where possible and check native key types. Tests use malformed adapter results and both built-in providers. |
| Inputs and workers | A detached view reports a zero length. A worker receiving shared memory cannot assume that its sender has relinquished write access. | Reject detached views and inconsistent byte lengths. The signing demo rejects shared memory and snapshots a bounded message. Tests cover intentional empty inputs, foreign-realm arrays, exact size limits and offset views. |
| Distribution integrity | The integrity CLI could accept a valid web directory paired with the other distribution's Node directory. The Node runtime itself already rejected a mismatched WASM digest. | Require the loader pin to match the checked WASM and reject duplicate manifest entries. In temporary installations change each binding and check rejection. Confirm a changed but valid WASM module fails before compilation. |
| Release evidence | Totals alone could miss substituted components, incomplete scans or skipped tests. A manifest digest alone did not require a specific set of artifact names. | Compare component versions and hashes with both lockfiles, require complete test and scan results, and verify the three expected subjects and exact manifest before privileged operations. Tests reject inconsistent reports, missing assets, unexpected files and symlinks. |

## Reproduce the review

After the [development setup](../CONTRIBUTING.md#getting-started), use Node.js 26+ and run the following in a clean checkout.

```sh
cargo fetch --locked
npm run build
npm run test:coverage
npm run test:security
npm run test:pack
```

For the installed standards-only package, real browsers, OpenSSL comparisons and release scans, follow the [complete build procedure](REPRODUCIBLE-BUILDS.md#repeat-the-automated-build-and-test-checks). Compare the [authenticated evidence](SUPPLY-CHAIN.md) with the deployed software. Local reviews and release attestations serve different purposes.

## Remaining limits

- External HSM and KMS integration used simulated adapters. Set service timeouts and authorize every key operation. A stalled operation can delay cleanup. The client cannot establish that an adapter is trustworthy.
- The worker demo uses disposable keys. Authenticate real keys independently and protect browser asset delivery. The Node integrity check relies on the loader itself.
- The review did not establish constant-time execution, reliable erasure of all copies, production suitability for a particular system or protection of real Bitcoin funds. [Known limitations](SECURITY-MODEL.md) still apply.
- Automated checks cannot rule out malware or unknown vulnerabilities. This is an internal review. The library has no independent audit or FIPS 140 validation. See the [audit record](SECURITY-AUDITS.md) and [reporting policy](../SECURITY.md).

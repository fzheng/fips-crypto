# Deployment threat model

Consider three assets separately. Protect the software supply chain, control access to private keys and shared secrets, and preserve the authenticity of protocol messages. The [security model](SECURITY-MODEL.md) details implementation choices and remaining timing and memory risks.

| Trust boundary | What could go wrong | Control and residual risk |
| --- | --- | --- |
| Source to release | Malicious changes, compromised tooling, incorrect archive | Review diffs, pin inputs, rebuild and [verify attestations](SUPPLY-CHAIN.md). A compromised builder can produce consistent results. |
| Registry or web origin to runtime | Replacement JS, WASM or worker | Authenticate the entire archive, pin the lockfile, restrict web origins and deploy reviewed assets together. The Node digest assumes a trusted loader. Browsers trust application delivery. |
| Application to provider | Wrong algorithm, cross-client handle reuse, unauthorized signing | Pin a provider and allowlist, authorize key references and enforce limits in the service. An adapter runs with application trust. A worker or opaque handle alone cannot isolate malicious application code. |
| Caller to primitive | Replay, unauthenticated peer key or reused context | Bind the protocol, identity, operation and version to the message. Use a reviewed protocol for negotiation, key derivation, authentication and replay protection. |
| Test code to application code | Repeated ML-KEM test input or exposed backup | Use the [provider client](PROVIDERS.md) for live exchanges. Keep `/testing` in test projects. Review raw [seeded calls](MIGRATION.md#upgrading-to-220) in both 2.x distributions. Treat backups as private keys. |
| Host and memory | Exposed secrets, weak randomness, timing leakage or exhausted workers | Fail when secure randomness is unavailable, limit concurrency and input sizes, clear owned buffers and restrict dump access. JavaScript and WASM cannot guarantee erasure or constant-time execution. |
| Pilot to production | Test keys, draft Bitcoin operations or recovery code enter a live system | Separate environments, use disposable keys and install the [restricted distribution](STANDARDS-BUILD.md) when policy excludes optional code. Never use the draft APIs to protect funds. |

Review deployment-specific assumptions with the system owner. A local or remote key service needs independent authorization, logging, availability, rate-limit, backup and rotation controls. Never log key bytes or derived secrets.

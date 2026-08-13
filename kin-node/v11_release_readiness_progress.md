# KIN V1.1 security and product-correctness readiness

Date: 2026-08-13

Starting audited `main`: `1285a68f368f6af379687b67fe2610c010f64a28`

Remediation branch: `codex/v11-security-correctness-remediation`

## Outcome

The post-productization automatable blockers are implemented and green in the final local validation. This document does not authorize a release and does not claim production readiness. Branch CI, merge, and a complete new `main` CI run must still establish the replacement freeze SHA before physical acceptance begins.

## Closed implementation areas

1. Canonical `kin.identity-binding/1` signatures bind protocol version, username, Ed25519 key, and X25519 key. Unsigned, malformed, oversized, or modified invites are rejected without trust writes.
2. Directory first registration and endpoint updates require canonical fresh Ed25519-owner signatures, durable replay rejection, immutable Ed25519/X25519 identity keys, and permanent username ownership.
3. First Flight restore matches both derived public keys against the authenticated directory before commit; failed and partial operations preserve valid existing identity state. New identity setup completes only after authoritative signed registration.
4. Windows autostart and every persistent integration target the installed executable. Per-profile runtime ownership uses an OS guard that closes the incomplete-PID-file race. Live upgrade stops the old runtime, safely replaces the executable, preserves profile state, and starts a single new owner.
5. OpenRouter, OpenAI, and Ollama use their provider presets. Injected lightweight validation proves credentials/model or local endpoint/model before non-secret readiness metadata and an agent are committed.
6. Card-sync uses durable TTL-bounded request/deduplication state, freshness/signature/sender/correlation checks, and one-time response consumption. Complete responses reconcile missing/disabled cards without deleting audit history or widening permissions.
7. All active relay sources in a product build enforce HTTPS, non-loopback, non-placeholder, no credentials, no query, and no fragment. Development localhost remains source-build only.
8. First Flight no longer calls a keypress a collaboration; it enters the existing Dispatch path and records collaboration only after a real persisted session, or explicitly records “collaborate later.” Network errors provide Retry/Cancel, the card-sync column is named accurately, and Settings exposes useful redacted product state and safe controls.
9. Release preparation rejects unexpected stale files and writes a deterministic manifest over the exact six expected outputs.
10. Candidate-only frozen automation and fake-model seams are explicitly guarded. Official frozen builds reject them.

## Final local automated evidence

- Node/TUI normal suite: `1732 passed, 6 deselected`; the six deselected tests are the separately executed real-process smoke marker.
- Real-process smoke: `6 passed, 1732 deselected`.
- Unique node pytest tests: `1738`, all passed across the normal and smoke invocations.
- TUI snapshots: `101 passed` within the node suite.
- Relay suite: `15 passed`.
- Total unique pytest tests across node and relay: `1753 passed`, `0 failed`; no required test is skipped.
- All shipped `kin` and `scripts` modules compile.
- Node and relay wheel/sdist builds succeed and their wheels import from separate clean virtual environments.
- The exact Windows dependency lock audit reports no known vulnerabilities.
- The self-contained candidate build and product lifecycle smoke pass.
- The disposable Windows Credential Manager write/read/equality/delete/confirm-delete smoke passes without exposing the secret.
- Frozen two-profile HTTPS E2E passes authenticated directory registration, signed pairing, automatic card sync, two real adapter/orchestrator/policy turns, dispatch/accept/final result, offline exactly-once restart, deterministic redacted exports, zero public endpoint, runtime health/clean stop, and live-runtime upgrade with state preservation.

## CI gate shape

The workflow runs Node/TUI and relay on Python 3.11/3.12 across Windows, Ubuntu, and macOS; real-process smoke on Windows; clean wheel installs and package builds on Windows/Ubuntu; Windows dependency audit; and a Windows product job containing self-contained install/autostart/uninstall, actual credential backend, frozen HTTPS relay-only E2E, guarded real agent turns, exactly-once restart, and live-runtime upgrade. The normal suites contain the identity-binding, directory ownership, card-sync replay, relay adversarial, onboarding rollback, HTTPS downgrade, and runtime-lock regressions.

## Gates that remain external or human

1. Merge remediation and require the complete new `main` workflow to pass; record that exact SHA as the new code freeze.
2. Deploy and validate the final production HTTPS relay configuration.
3. Build a candidate at the freeze SHA and run the documented procedure on two genuinely independent Windows machines/accounts with real provider configuration and no developer conveniences.
4. Obtain final product and security signoff.
5. Only afterward create the trusted signed `v1.1.0` tag, build the exact artifact set, apply Authenticode if required, and publish the GitHub release.

Until those gates are complete, the decision remains **NO RELEASE**.

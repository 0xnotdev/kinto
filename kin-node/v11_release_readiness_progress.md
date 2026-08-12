# KIN V1.1 Final Repository Readiness

Date: 2026-08-12
Branch: `codex/v11-final-productization`
Authority: Master Spec sections 3.2, 6-10, 15.11-15.12 and TUI System
sections 14.10-14.11.

## Repository outcome

The V1.1 implementation and automated release-candidate assets are complete.
The release decision remains **NO RELEASE** until signed publication, physical
two-laptop acceptance, and product/security owner authority are complete. The
repository is ready for those human gates; it is not yet a published signed
release.

## Final defects found and closed

The earlier release-readiness pass fixed version/package metadata, exact Windows
dependency constraints, First Flight/TUI reachability, encrypted durable queues,
the production synchronization loop, safe tag-in, all four adapter entry points,
deterministic snapshots, installer checksum authority, protocol-version drift,
and plaintext objective/approval writers.

This final productization pass additionally closed:

1. CI terminal-width assumptions, an incorrectly selected performance smoke
   test, the relay's undeclared cryptography dependency, and stale Action setup
   versions.
2. Incoming sessions that appeared in Needs You but had no production
   accept/decline/clarify action. CLI and TUI now share signed owner-response
   paths.
3. The normalized adapter orchestrator having no production caller. CLI and TUI
   now run one explicitly bounded local agent turn through it.
4. Webhook credential lookup silently skipping authentication, embedded BYOK
   credentials not being loaded, SDK timeouts leaving owner code alive, and
   local-command nonzero/malformed/unbounded output being treated as success.
5. Adapter output scrubbing that omitted error, approval, artifact, and
   credential-reference fields.
6. Pause/cancel/resume, artifact offers, auto-accepts, and terminal retry paths
   bypassing or losing the signed direct-to-relay-to-encrypted-local-queue
   delivery pipeline.
7. HTTP 200 responses without a valid transport acknowledgement being reported
   as delivered, plus raw transport failures being retained as durable error
   text.
8. Initial CLI/TUI dispatch failing to pass the configured relay URL to the
   V1.1 transport when direct delivery was unavailable.
9. CI clean-wheel validation covering only the node distribution. It now imports
   the node/TUI and relay production entry points from separate clean installs.

## Final automated evidence

- Python 3.11 Node/TUI: `1646 passed, 5 deselected`; all `101 snapshots passed`.
- Python 3.12 Node/TUI: `1646 passed, 5 deselected`; all `101 snapshots passed`.
- Real-process Windows smoke: `5 passed, 1646 deselected`.
- Relay on Python 3.11 and Python 3.12: `12 passed` on each runtime.
- Release-readiness and performance gate: `11 passed`.
- Focused final transport/CLI regression matrix: `75 passed`.
- Policy/state/transport/artifact/vault matrix: `162 passed`.
- Production adapter/TUI/transport matrix: `146 passed`; all four real adapter
  implementations traverse the actual orchestrator boundary.
- Shipped modules compile successfully under the supported runtimes.
- Node and relay wheel/sdist builds succeed; both wheels clean-install, report or
  import version `1.1.0`, and the installed relay serves its OpenAPI endpoint.
- Exact `release/requirements-windows.lock` audit:
  `No known vulnerabilities found`.

The single warning in test output is Starlette's upstream notice that its
current `httpx`-backed `TestClient` compatibility layer will move to `httpx2`;
it is not a runtime failure or an unhandled product path.

## Real / fixture boundary

- Smoke tests launch actual relay and node subprocesses on loopback ports. Alice
  and Bob use separate homes, databases, keys, and worker processes.
- Cryptographic tests use real Ed25519/X25519 operations, encrypted SQLite
  payloads/artifacts, and separate profiles. HTTP is mocked only when isolating
  the external edge.
- Snapshot fixtures pin terminal capabilities and clocks; they do not replace
  the real-process smoke boundary.
- Clean-wheel tests use isolated virtual environments and no editable package
  dependency.

## External release gates still open

1. Review this branch and create/verify trusted signed tag `v1.1.0`.
2. Run `scripts/build_release.ps1` from that exact clean signed tag and publish
   both distributions plus `SHA256SUMS` to the matching immutable GitHub release.
3. Run `docs/v1.1/TWO-LAPTOP-ACCEPTANCE.md` on two independent Windows laptops
   and accounts, with no database/protocol edits and redacted evidence only.
4. Record product and security owner approval in
   `docs/v1.1/RELEASE-CHECKLIST.md`.

The build script and documentation intentionally refuse to represent these
human authorities as complete.

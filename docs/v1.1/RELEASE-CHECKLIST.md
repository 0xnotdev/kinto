# KIN V1.1 release checklist

Release candidate: `1.1.0`

Signed tag: `v1.1.0`

Date: __________

- [ ] Final real non-placeholder HTTPS product relay is deployed and supplied as `-DefaultRelayUrl`.
- [ ] Clean checkout CI is green for every required job execution: Node+TUI 6, Relay 6, packaging 2, real-process smoke 1, and Windows product 1. Record the exact run URL, SHA, and conclusions rather than relying on a historical job count.
- [ ] Full unit/integration/transport/security/TUI/snapshot/accessibility suites have zero failures and no required-gate skips.
- [ ] Security adversarial coverage passes for signed identity binding/tampering, authenticated directory ownership/replay, card-sync replay/correlation, relay transport, HTTPS downgrade, onboarding rollback, and runtime single-instance ownership.
- [ ] Fresh-user relay-only Alice/Bob smoke passes with two runtimes, automatic authoritative card sync, offline recovery, no duplicates, and redacted deterministic exports.
- [ ] The frozen candidate gate proves two installed isolated profiles, signed pairing, actual adapter/orchestrator/policy turns, automatic card sync, offline exactly-once restart, runtime status/stop, and live-runtime upgrade over an isolated HTTPS relay.
- [ ] The Windows candidate writes, reads, compares, deletes, and confirms deletion of a disposable secret through the production Windows Credential Manager seam without logging it.
- [ ] `KIN-Setup-1.1.0.exe --product-smoke` proves self-contained launch, First Flight, installed-executable autostart, runtime start/stop, upgrade, and profile-safe uninstall.
- [ ] Exact release dependencies pass audit; compile and clean-wheel install gates pass.
- [ ] No high or critical unmitigated security finding exists.
- [ ] Clean `v1.1.0` tag is signed by a trusted release key and `scripts/build_release.ps1 -DefaultRelayUrl https://…` succeeds.
- [ ] The release directory contains exactly `KIN-Setup-1.1.0.exe`, both node distributions, both relay distributions, and `requirements-windows.lock`; deterministic `SHA256SUMS` has one sorted entry for each of those six artifacts and no stale files.
- [ ] Windows artifact has the approved Authenticode signature, or the owner explicitly records why an unsigned artifact is acceptable.
- [ ] Physical two-laptop acceptance passes without Python, Git, `KIN_RELAY_URL`, cloudflared, YAML, a second terminal, `kin serve`, or manual `kin fetch`.
- [ ] Install, upgrade preservation, default uninstall preservation, explicit destructive removal, recovery, privacy, and relay operations are reviewed.

Product owner: ____________________  Date: __________  Decision: RELEASE / NO RELEASE

Security owner: ___________________  Date: __________  Decision: RELEASE / NO RELEASE

Release owner: ____________________  Date: __________  Published artifact/hash: ____________________

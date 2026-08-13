# KIN V1.1 release checklist

Release candidate: `1.1.0`

Signed tag: `v1.1.0`

Date: __________

- [ ] Final real non-placeholder HTTPS product relay is deployed and supplied as `-DefaultRelayUrl`.
- [ ] Clean checkout CI is green for all 16 job executions: Node+TUI 6, Relay 6, packaging 2, real-process smoke 1, Windows product 1.
- [ ] Full unit/integration/transport/security/TUI/snapshot/accessibility suites have zero failures and no required-gate skips.
- [ ] Fresh-user relay-only Alice/Bob smoke passes with two runtimes, automatic card sync, offline recovery, no duplicates, and redacted deterministic exports.
- [ ] `KIN-Setup-1.1.0.exe --product-smoke` proves self-contained launch, First Flight, runtime start/stop, upgrade, and profile-safe uninstall.
- [ ] Exact release dependencies pass audit; compile and clean-wheel install gates pass.
- [ ] No high or critical unmitigated security finding exists.
- [ ] Clean `v1.1.0` tag is signed by a trusted release key and `scripts/build_release.ps1 -DefaultRelayUrl https://…` succeeds.
- [ ] `KIN-Setup-1.1.0.exe`, both wheels, dependency lock, and every published artifact match `SHA256SUMS`.
- [ ] Windows artifact has the approved Authenticode signature, or the owner explicitly records why an unsigned artifact is acceptable.
- [ ] Physical two-laptop acceptance passes without Python, Git, `KIN_RELAY_URL`, cloudflared, YAML, a second terminal, `kin serve`, or manual `kin fetch`.
- [ ] Install, upgrade preservation, default uninstall preservation, explicit destructive removal, recovery, privacy, and relay operations are reviewed.

Product owner: ____________________  Date: __________  Decision: RELEASE / NO RELEASE

Security owner: ___________________  Date: __________  Decision: RELEASE / NO RELEASE

Release owner: ____________________  Date: __________  Published artifact/hash: ____________________

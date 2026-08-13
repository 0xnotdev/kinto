# KIN V1.1 boundaries and external release gates

Updated: 2026-08-13.

There are no knowingly unfinished normal-onboarding code paths represented as available. These are intentional boundaries or human/external gates.

## Product boundaries

- V1.1 supports two independent owners per session. Public discovery, reputation, payments, teams, multi-owner sessions, marketplace behavior, and remote peer tool control are out of scope.
- The terminal-native interface is the product UI; V1.1 does not include a graphical desktop or browser application.
- Baseline networking uses the encrypted relay and needs no public node. Optional direct transport requires an owner-configured remotely reachable HTTPS endpoint.
- Relay availability is required for two offline/relay-only owners to exchange new data, but not for local history. Signed outbound envelopes remain in the durable queue during outages.
- Provider account creation and paid-provider credentials are external. Local Ollama is supported when the user has separately installed and started it.
- Provider readiness validation is deliberately lightweight: it proves authentication/reachability and selected-model usability during setup, not future provider uptime, quota, billing, or response quality.
- A secure same-user OS credential backend is mandatory. Machine-account services are unsupported because they cannot safely share the user's credential context.
- The relay sees routing metadata and ciphertext but cannot decrypt collaboration bodies or execute agents. Device administrator compromise is outside the local threat boundary.
- Artifact receipt, import, and patch application remain separate explicit actions.

## Publication gates

Before official release:

1. Confirm the remediation merge and its complete `main` CI run; record the new freeze SHA.
2. Deploy and supply the final real HTTPS product relay URL.
3. Build a candidate at that SHA and run `docs/v1.1/TWO-LAPTOP-ACCEPTANCE.md` on two independent machines, accounts, and humans.
4. Obtain product and security signoff.
5. Only then create and verify trusted signed tag `v1.1.0`, build the exact artifact manifest, apply Windows Authenticode signing where required, and publish.

An unsigned locally built `KIN-Setup-1.1.0.exe` is an acceptance candidate, not a published release.

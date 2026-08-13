# V1.1 product architecture

## Product network configuration

`kin.network.config.resolve_network_config` is the sole network resolver used by CLI, TUI, node runtime, pairing, delivery, and card synchronization. Precedence is explicit runtime input, developer environment override, profile-local advanced override, packaged product default, then localhost only for non-product development builds. In product builds every active source—not only the packaged default—must be a real non-loopback HTTPS URL without credentials, query, fragment, or placeholder host.

An absent public endpoint is represented consistently as an empty directory/contact value and `None` in typed process state. HTTP and loopback listeners are never advertised. Optional direct HTTPS delivery remains an optimization; the encrypted relay is fallback.

## Same-user runtime

`kin.runtime` owns relay polling, durable retry, peer-card controls, inbound session ingestion, health, and reconnect timing. A per-profile PID lock prevents duplicate consumers and recovers stale ownership. On Windows a per-user Startup VBS launches the same product executable invisibly at sign-in, preserving access to that user's credential manager. It is never a machine service.

The public health surface is limited to running, profile, relay connection, last successful sync, pending outbound count, direct-endpoint presence, process ID, and version.

## Trusted peer-card synchronization

After explicit fingerprint verification, each runtime places a signed `kin.card-sync/1` control request inside the existing X25519-encrypted mailbox. Durable bounded tables track timestamp freshness, request IDs, expected peers, expiration, deduplication, and one-time response consumption across restarts. The receiving runtime binds the relay sender hint to the verified contact key, validates version/signature/size/request identity, projects through the existing PublishedAgentCard contract, and returns a signed encrypted response. A complete response is authoritative: omitted or disabled peer cards stop being dispatchable while audit history remains, and later reappearance still passes through the existing stale/review rules.

The relay cannot search cards or read their safe projection. Private cards, adapter details, commands, paths, private URLs, credentials, boundaries, and autonomy rules never enter the response.

## First Flight domain services

First Flight composes identity/keychain/storage primitives through provider, generated-agent, and invite services. New usernames are completed only after an authoritative signed directory registration. Restore verifies the derived Ed25519 and X25519 public keys against the authenticated directory identity before durable mutation. Partial failure rolls back only newly written state. Provider defaults are selected per provider and a lightweight injectable credential/model/endpoint check must pass before readiness metadata and a generated agent are committed. Provider credentials use the existing provider-keyed credential seam. Generated embedded cards are canonical validated YAML written atomically with deny-by-default boundaries and always-ask autonomy; users do not author that YAML.

Invites are bounded versioned `kin://pair/` values containing a canonical `kin.identity-binding/1` payload signed by the included Ed25519 identity key. The signature binds protocol version, username, Ed25519 public key, and X25519 public key; a checksum remains only for accidental-copy detection. Parsing is exact-schema, size-bounded, signature-verifying, and side-effect free. Trust is written only by the explicit fingerprint confirmation service.

## Windows distribution

The pinned PyInstaller build produces one self-contained executable. First launch atomically copies it into the per-user version directory, creates Start menu and URI integration under HKCU, enables same-user autostart against the installed copy, and launches the terminal-native TUI. Upgrade first stops the owned runtime and replaces only the executable while preserving `%USERPROFILE%\.kin`; default uninstall also preserves that profile.

CI builds the candidate executable and drives two isolated installed profiles through a candidate-only command surface. All KIN operations execute inside the frozen artifact: authenticated identity/directory setup, signed pairing, automatic card sync, real adapter/orchestrator/policy turns, offline exactly-once recovery, export, runtime status/stop, and live-runtime upgrade. The orchestration relay is HTTPS on an isolated non-loopback CI address with a short-lived test certificate; the candidate-only fake model and trust controls are guarded from official frozen builds.

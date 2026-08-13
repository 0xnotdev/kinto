# V1.1 product architecture

## Product network configuration

`kin.network.config.resolve_network_config` is the sole network resolver used by CLI, TUI, node runtime, pairing, delivery, and card synchronization. Precedence is explicit runtime input, developer environment override, profile-local advanced override, packaged product default, then localhost only for non-product development builds. Release-product defaults must be real non-loopback HTTPS URLs.

An absent public endpoint is represented consistently as an empty directory/contact value and `None` in typed process state. HTTP and loopback listeners are never advertised. Optional direct HTTPS delivery remains an optimization; the encrypted relay is fallback.

## Same-user runtime

`kin.runtime` owns relay polling, durable retry, peer-card controls, inbound session ingestion, health, and reconnect timing. A per-profile PID lock prevents duplicate consumers and recovers stale ownership. On Windows a per-user Startup VBS launches the same product executable invisibly at sign-in, preserving access to that user's credential manager. It is never a machine service.

The public health surface is limited to running, profile, relay connection, last successful sync, pending outbound count, direct-endpoint presence, process ID, and version.

## Trusted peer-card synchronization

After explicit fingerprint verification, each runtime places a signed `kin.card-sync/1` control request inside the existing X25519-encrypted mailbox. The receiving runtime binds the relay sender hint to the verified contact key, validates version/signature/size/request identity, projects through the existing PublishedAgentCard contract, and returns a signed encrypted response. The requester validates and feeds cards into the existing cache/stale-review logic.

The relay cannot search cards or read their safe projection. Private cards, adapter details, commands, paths, private URLs, credentials, boundaries, and autonomy rules never enter the response.

## First Flight domain services

First Flight composes identity/keychain/storage primitives through provider, generated-agent, and invite services. Provider credentials use the existing provider-keyed credential seam. Generated embedded cards are canonical validated YAML written atomically with deny-by-default boundaries and always-ask autonomy; users do not author that YAML.

Invites are bounded versioned `kin://pair/` values containing only public identity bootstrap keys plus a corruption checksum. Parsing is side-effect free. Trust is written only by the explicit fingerprint confirmation service.

## Windows distribution

The pinned PyInstaller build produces one self-contained executable. First launch atomically copies it into the per-user version directory, creates Start menu and URI integration under HKCU, enables same-user autostart, and launches the terminal-native TUI. Upgrade preserves `%USERPROFILE%\.kin`; default uninstall also preserves it.

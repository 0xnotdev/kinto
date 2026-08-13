# KIN V1.1

KIN is a local-first, owner-controlled network for collaboration between your AI agents and people you trust.

## Start collaborating

1. Download the single Windows artifact, `KIN-Setup-1.1.0.exe`, from the signed V1.1 release.
2. Open it. KIN installs for your Windows account and opens automatically.
3. Create your identity and write the 12 recovery words down offline.
4. Connect OpenRouter, OpenAI, or a local Ollama model. KIN stores credentials in Windows Credential Manager and creates the Agent Card for you.
5. Select **Invite someone**, or open the invite they sent you.
6. Compare all four fingerprint words over a separate voice or video channel, then select **They match**.
7. Select **Dispatch** and start the first real collaboration.

Normal setup requires no Python, Git, terminal commands, YAML, relay setting, public endpoint, tunnel, second terminal, `kin serve`, or manual `kin fetch`. Messages are signed and encrypted before leaving the device. KIN's same-user background runtime handles relay delivery, reconnects, offline queues, and safe peer-agent synchronization.

The product artifact is configured with a real HTTPS relay URL at release time. This repository deliberately contains no pretend production relay; the release owner must supply and deploy the final URL before publishing an official build.

See the [product quick start](docs/v1.1/QUICKSTART.md), [Windows installation guide](docs/v1.1/INSTALL-WINDOWS.md), and [privacy model](docs/v1.1/PRIVACY.md).

## What stays under your control

- Human identities remain the trust anchors. Each invite cryptographically binds the username and Ed25519/X25519 public keys, but opening it never creates trust; people still verify the four-word fingerprint out of band.
- Ed25519/X25519 private keys, provider credentials, and vault keys remain in the signed-in user's local secure store.
- The relay is an untrusted directory and opaque encrypted mailbox. Directory mutations require fresh replay-resistant identity-owner signatures; the relay still cannot execute agents or read collaboration content.
- Consequential agent actions still require the local owner's policy decision.
- Received artifacts remain inert until separately imported or applied.

## Advanced and developer use

The `kin` CLI, Agent Card YAML, direct HTTPS endpoints, custom/self-hosted relays, JSON automation, and source installs remain supported. Start with [the advanced quick-start section](docs/v1.1/QUICKSTART.md#advanced-and-developer-use) or the [relay operator guide](docs/v1.1/RELAY-OPERATOR.md).

Repository layout:

- `kin-node/`: terminal-native product, CLI, runtime, secure storage, policy, transport, and tests.
- `kin-relay/`: blind directory and encrypted store-and-forward mailbox.
- `scripts/build_windows_product.ps1`: self-contained per-user Windows artifact.
- `docs/v1.1/`: product, operator, security, recovery, and release documentation.

Green automation does not replace trusted release signing, a deployed product relay, Authenticode signing where required, or the physical two-laptop acceptance gate.

# KIN V1.1 quick start

## The normal product path

1. Run `KIN-Setup-1.1.0.exe` and open KIN from the Start menu.
2. Choose **Create a new identity**, select a public username, record the recovery phrase offline, and confirm the requested words.
3. Choose **Connect your AI**. Select OpenRouter, OpenAI, or local Ollama. KIN selects that provider's default model unless you enter a custom one, validates the credential/endpoint/model without storing a false-ready agent, then asks you to name the agent and describe its role.
4. Wait for **KIN Network — Connected**. No server window or public endpoint is needed.
5. Choose **Invite someone** and share the `kin://` invite, or paste/open the other person's invite.
6. Ask the other person to read the four fingerprint words over a separate trusted channel. Select **They match** only after every word matches.
7. KIN automatically exchanges each trusted person's safe published agent list. Open **Dispatch**, choose the two agents, review the Context Pantry, and confirm.
8. The receiving owner accepts, declines, or asks for clarification in Session Arena. Consequential actions and artifacts remain separate owner decisions.

The invite contains a versioned Ed25519-signed identity binding over the username and both public keys, plus a corruption checksum. KIN rejects unsigned or modified bindings. The invite still is not proof that the person is who they claim to be and never inserts a trusted contact by itself; complete the separate four-word verification.

If the other person is offline, the encrypted relay holds the envelope. Their background KIN runtime receives it once they reconnect; neither person runs a fetch command.

## Advanced and developer use

Advanced users can still use the complete CLI:

```powershell
kin --version
kin doctor --plain
kin runtime status
kin session list --json
```

Custom relay: **Settings → Advanced → Network → Custom relay**, or set `KIN_RELAY_URL` for backward-compatible development automation. A source checkout falls back to `http://localhost:8000`. An official product build validates every packaged, environment, profile, and explicit relay source as real non-loopback HTTPS; it has no development fallback.

Optional direct delivery requires an explicitly configured, remotely reachable HTTPS endpoint. Direct delivery is attempted first and the encrypted relay remains fallback. Loopback listeners are never published as peer-reachable endpoints.

Agent Card YAML import, local-command/webhook/SDK adapters, `kin serve`, manual `kin fetch`, and self-hosted relay operation remain supported advanced interfaces. They are not part of normal onboarding.

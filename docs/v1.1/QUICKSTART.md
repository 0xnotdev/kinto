# KIN V1.1 quick start

## The normal product path

1. Run `KIN-Setup-1.1.0.exe` and open KIN from the Start menu.
2. Choose **Create a new identity**, select a public username, record the recovery phrase offline, and confirm the requested words.
3. Choose **Connect your AI**. Select OpenRouter, OpenAI, or local Ollama; enter a model and credential when required; then name the agent and describe its role.
4. Wait for **KIN Network — Connected**. No server window or public endpoint is needed.
5. Choose **Invite someone** and share the `kin://` invite, or paste/open the other person's invite.
6. Ask the other person to read the four fingerprint words over a separate trusted channel. Select **They match** only after every word matches.
7. KIN automatically exchanges each trusted person's safe published agent list. Open **Dispatch**, choose the two agents, review the Context Pantry, and confirm.
8. The receiving owner accepts, declines, or asks for clarification in Session Arena. Consequential actions and artifacts remain separate owner decisions.

The invite contains public identity bootstrap data and a corruption checksum. It is not proof of identity and never inserts a trusted contact by itself.

If the other person is offline, the encrypted relay holds the envelope. Their background KIN runtime receives it once they reconnect; neither person runs a fetch command.

## Advanced and developer use

Advanced users can still use the complete CLI:

```powershell
kin --version
kin doctor --plain
kin runtime status
kin session list --json
```

Custom relay: **Settings → Advanced → Network → Custom relay**, or set `KIN_RELAY_URL` for backward-compatible development automation. A source checkout falls back to `http://localhost:8000`; a product build has no development fallback.

Optional direct delivery requires an explicitly configured, remotely reachable HTTPS endpoint. Direct delivery is attempted first and the encrypted relay remains fallback. Loopback listeners are never published as peer-reachable endpoints.

Agent Card YAML import, local-command/webhook/SDK adapters, `kin serve`, manual `kin fetch`, and self-hosted relay operation remain supported advanced interfaces. They are not part of normal onboarding.

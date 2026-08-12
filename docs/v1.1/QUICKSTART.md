# KIN V1.1 quick start

Use a distinct profile and public username on each computer. Both computers must
point to the same operator-approved TLS relay:

```powershell
$env:KIN_RELAY_URL = 'https://relay.example.invalid'
kin --profile alice pair
kin --profile alice configure
kin --profile alice tui
```

First Flight creates or restores the local identity and imports a local agent
card. Provider credentials stay in the OS keychain. Start the local node in a
second terminal:

```powershell
$env:KIN_RELAY_URL = 'https://relay.example.invalid'
kin --profile alice serve --tunnel
```

If `cloudflared` is unavailable, use a public HTTPS endpoint you operate:

```powershell
kin --profile alice serve --host 0.0.0.0 --public-endpoint https://alice.example
```

Pair by username and compare every fingerprint word over a separate trusted
channel. Do not accept screenshots or fingerprint text sent through the KIN
connection being paired:

```powershell
kin --profile alice pair bob
kin --profile alice contacts --plain
kin --profile alice doctor --plain
```

Use `d` in the TUI for Dispatch, select both agents explicitly, review Context
Pantry items, and confirm. The same core path is scriptable:

```powershell
$Dispatch = kin --profile alice dispatch --peer bob `
  --sender-agent alice-agent --receiver-agent bob-agent `
  --type ask --goal 'Review this plan.' --max-turns 4 --json | ConvertFrom-Json
$SessionId = $Dispatch.result.session_id
```

The receiving owner accepts, declines, or asks for clarification. An accepted
session advances only when its selected local agent is run:

```powershell
kin --profile bob fetch
kin --profile bob session respond $SessionId --decision accept --agent bob-agent --plain
kin --profile bob session advance $SessionId --plain
kin --profile bob session message $SessionId 'Owner-visible message.' --plain
```

Consequential actions appear only on the executing owner's computer. In Arena,
`a` approves once, `b` grants only edited bounded authority, and `d` denies.
Artifacts remain inert until separately reviewed: select an Output and press `v`
to import, or `a` to preview and confirm patch application. Export from Arena
with Ctrl+E or use:

```powershell
kin --profile alice session export $SessionId --format json --output .\session.json --json
```

For automation use `--json`; for constrained terminals use `--plain`. The full
physical release procedure is `TWO-LAPTOP-ACCEPTANCE.md`.

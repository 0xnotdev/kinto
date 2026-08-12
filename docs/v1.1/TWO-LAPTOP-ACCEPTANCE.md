# Two-laptop V1.1 acceptance

This is the mandatory physical release gate. Use two independent Windows
laptops, Windows accounts, KIN profiles, and humans. Different networks are
preferred. Do not substitute two profiles on one computer for the signed
release decision.

Record only redacted timestamps, versions, state labels, delivery states,
durations, artifact sizes, and hash equality. Never record recovery words,
private or provider keys, absolute paths, session content, database files, or
ciphertext.

## 1. Preconditions and evidence directory

The release owner supplies the same TLS relay URL to both owners. Replace the
example once, then keep each terminal's environment consistent:

```powershell
$env:KIN_RELAY_URL = 'https://relay.example.invalid'
$Evidence = Join-Path $env:TEMP 'kin-v11-redacted-evidence'
New-Item -ItemType Directory -Force $Evidence | Out-Null
kin --version | Tee-Object (Join-Path $Evidence 'version.txt')
```

The output must be `KIN 1.1.0 (protocol 1.1)`. Before installation, both humans
must verify the signed `v1.1.0` tag and release checksums using
`INSTALL-WINDOWS.md`. Time the supported install; the target is under five
minutes per clean account, excluding provider enrollment.

Use unique public usernames. In the examples below, replace
`alice-v11-acceptance` and `bob-v11-acceptance` everywhere if those names are
already registered.

On Alice:

```powershell
$Profile = 'alice-v11'
$Username = 'alice-v11-acceptance'
$Peer = 'bob-v11-acceptance'
$AgentId = 'alice-agent'
```

On Bob:

```powershell
$Profile = 'bob-v11'
$Username = 'bob-v11-acceptance'
$Peer = 'alice-v11-acceptance'
$AgentId = 'bob-agent'
```

## 2. First Flight, provider, and agent card

On each laptop, run the following and enter that laptop's `$Username` when
prompted. Write the generated recovery phrase offline, confirm the requested
words, and do not copy the phrase into the evidence directory.

```powershell
kin --profile $Profile pair
kin --profile $Profile configure --provider openrouter --model openrouter/google/gemini-2.5-flash:free
```

The second command prompts securely for that owner's provider key. A different
LiteLLM provider/model is acceptable if the agent card below is changed to the
same values.

Create and import the local embedded-agent card. On Alice:

```powershell
$Card = Join-Path $env:TEMP 'alice-agent.yaml'
@"
schema_version: '1.1'
id: alice-agent
name: Alice Acceptance Agent
description: Bounded embedded agent for the V1.1 physical acceptance run.
adapter:
  type: embedded
  provider: openrouter
  model: openrouter/google/gemini-2.5-flash:free
capabilities:
  tags: [acceptance, collaboration]
  accepts: [text/plain]
  produces: [text/plain]
boundaries:
  network_access: deny
  filesystem: none
  shell: deny
  max_runtime_seconds: 120
  max_artifact_bytes: 1048576
autonomy:
  relay_information: always_ask
  propose_actions: always_ask
  execute_local_actions: always_ask
"@ | Set-Content -Encoding utf8 $Card
kin --profile $Profile agent validate $Card --plain
kin --profile $Profile agent import $Card --plain
kin --profile $Profile agent enable $AgentId --plain
kin --profile $Profile agent list --plain
```

On Bob, run the same block with `bob-agent`, `Bob Acceptance Agent`, and
`bob-agent.yaml`. Delete the temporary card after import; the profile retains its
validated copy.

```powershell
Remove-Item -LiteralPath $Card
```

## 3. Start nodes and pair identities

Open a second PowerShell terminal on each laptop, set the same relay URL and
matching profile, then keep the command running:

```powershell
$env:KIN_RELAY_URL = 'https://relay.example.invalid'
kin --profile alice-v11 serve --tunnel
```

Bob substitutes `bob-v11`. If `cloudflared` is unavailable, use an
operator-managed TLS endpoint as documented in `QUICKSTART.md`; do not publish a
plain HTTP internet endpoint.

Back in the first terminal, run this on both laptops:

```powershell
kin --profile $Profile pair $Peer
```

Both screens must show the same four fingerprint words. Alice reads them to Bob
over a separate trusted voice/video channel, Bob reads them back, and each human
types `y` only after an exact match. Do not use a screenshot or the KIN channel
being paired as the verification channel.

```powershell
kin --profile $Profile contacts --plain
kin --profile $Profile doctor --plain | Tee-Object (Join-Path $Evidence 'doctor.txt')
```

Doctor must pass version, keychain, identity, relay directory, node/tunnel, card
validation, inbox, and recovery. Provider configuration must not appear in its
output beyond a pass/fail state.

## 4. Dispatch, owner acceptance, and live agent turns

On Alice:

```powershell
$Dispatch = kin --profile $Profile dispatch `
  --peer $Peer `
  --sender-agent alice-agent `
  --receiver-agent bob-agent `
  --type ask `
  --goal 'Return a concise two-line release-readiness recommendation. End the final answer with FINAL_RESULT:' `
  --max-turns 4 `
  --json | ConvertFrom-Json
$SessionId = $Dispatch.result.session_id
$Dispatch.result | Select-Object session_id,status
```

The result must contain a real `sess_...` identifier and an honest `delivered`
or `queued` state. Record the state, not the identifier. Start a stopwatch when
Alice dispatches.

On Bob, wait for the running node to synchronize; use `fetch` if necessary:

```powershell
kin --profile $Profile fetch
$Sessions = kin --profile $Profile session list --json | ConvertFrom-Json
$SessionId = ($Sessions.sessions | Sort-Object updated_at -Descending | Select-Object -First 1).session_id
kin --profile $Profile session open $SessionId --plain
kin --profile $Profile session respond $SessionId --decision accept --agent bob-agent --plain
```

Stop the timer when Bob sees `STATUS: OK`. The target from dispatch to an active
Arena is under five seconds on a normal connection; if manual `fetch` was needed,
record that fact and fail the live-delivery sub-gate.

Run one bounded agent turn on Bob, then one on Alice after synchronization:

```powershell
kin --profile $Profile session advance $SessionId --plain
kin --profile $Profile session open $SessionId --plain
```

On Alice, restore `$SessionId` from her dispatch output if opening a new shell,
then run:

```powershell
kin --profile $Profile fetch
kin --profile $Profile session advance $SessionId --plain
kin --profile $Profile session message $SessionId 'Owner-visible acceptance message.' --plain
```

Bob fetches and opens the session. Each peer-visible event must occur exactly
once and in the same order on both machines.

## 5. Relay fallback and restart recovery

Stop Bob's node with Ctrl+C. Alice sends another message while Bob is offline:

```powershell
kin --profile $Profile session message $SessionId 'Offline relay delivery probe.' --json
kin --profile $Profile session list --plain
```

The JSON result must say `queued_at_relay: true` or, if the relay is temporarily
unavailable too, `queued_locally: true`. It must never claim direct delivery.

Restart Bob's node in the second terminal and run on Bob:

```powershell
kin --profile $Profile fetch
kin --profile $Profile session recover $SessionId --plain
kin --profile $Profile session open $SessionId --plain
```

The offline probe must appear exactly once. Repeat `fetch` and `recover`; the
event count and ordering must not change. Interrupt and restart once more while
a session is active and confirm that the same durable state returns without a
traceback or lost owner draft.

## 6. Consequential-action ownership and denial

This sub-gate requires a reviewed release-test `local_command`, SDK, or webhook
agent whose adapter contract can emit an `approval_request`; the embedded card
above intentionally cannot request shell or workspace authority. Connect that
card through the normal `agent validate`, `agent import`, and `agent enable`
commands--never by editing SQLite.

Dispatch a bounded session to that agent and have it request one shell, external
network, or workspace-write action. On the executing owner's laptop:

```powershell
$Approvals = kin --profile $Profile approval list --json | ConvertFrom-Json
$Approval = $Approvals.approvals | Where-Object { $_.request.session_id -eq $SessionId } | Select-Object -First 1
kin --profile $Profile approval decide $Approval.request.approval_id `
  --session $SessionId `
  --decision deny `
  --reason 'Physical acceptance denial probe' `
  --plain
```

The other owner must not be offered the decision. Test a crafted command/file
path and secret-like request. After denial, `session advance` must not continue
the denied action, no target file or network side effect may exist, and the
audited decision must remain visible after restart.

## 7. Artifact review, import, and apply separation

Use the same consequential release-test agent to emit a small text artifact and
then a patch artifact. On the receiving laptop, open the TUI and Session Arena:

```powershell
kin --profile $Profile tui
```

Select the artifact in the Outputs lane. Verify provenance, MIME type, byte size,
stored SHA-256, computed SHA-256, and preview before acting. Press `v` to import
only after the separate import confirmation. For a patch, press `a`, review the
unified diff, and approve the distinct apply confirmation. Confirm that declining
either modal leaves the workspace unchanged and that import alone never applies
a patch.

## 8. Deterministic export and delayed replay

After both nodes have synchronized the terminal outcome, run on both laptops:

```powershell
$Export = Join-Path $Evidence 'session.json'
kin --profile $Profile session export $SessionId --format json --output $Export --json
$Hash = (Get-FileHash -Algorithm SHA256 $Export).Hash
$Hash
```

Compare only the hashes over the separate trusted channel. They must match.
Private notes, provider keys, recovery words, and local-only policy detail must
not appear. Reopen or recover the session one day later (or at the acceptance
plan's pinned time), export again without adding events, and require the same
hash.

## 9. Terminal, accessibility, and failure checks

On each laptop, repeat primary Home, Network, Inbox, Dispatch, and Arena
navigation at 80x24 and the normal terminal size. Exercise high contrast,
16-color, ASCII/reduced-motion, `--plain`, and `--json` paths. Confirm keyboard
focus, drafts, confirmation defaults, and recovery messages remain usable with
no traceback. A recoverable error must state what happened, what was preserved,
and the next action.

## 10. Pass/fail and sign-off

Fail the physical gate for any incorrect identity, fingerprint mismatch,
plaintext secret/content evidence, false delivery state, duplicate/lost event,
unauthorized approval, side effect after denial, hash mismatch, destructive
artifact shortcut, unrecoverable restart, or traceback.

Only after every item above and every CI job is green may product and security
owners sign `RELEASE-CHECKLIST.md`. Signed tag creation, release artifact
publication, and owner signatures remain human actions; until they complete, the
honest decision is **NO RELEASE**.

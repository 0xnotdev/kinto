# KIN V1.1 two-laptop product acceptance

This is the mandatory physical release gate. Use two independent Windows 10/11 laptops, two signed-in Windows accounts, two humans, and preferably two networks. Do not substitute two profiles on one computer for the release decision.

Record only redacted versions, timestamps, state labels, durations, event counts, artifact sizes, and hash equality. Never record recovery words, keys, credentials, absolute paths, private notes, plaintext collaboration bodies, databases, or ciphertext.

## 1. Product preconditions

On both laptops confirm:

- no Python or Git is required or used;
- no cloudflared is installed for this test;
- `KIN_RELAY_URL` is unset;
- no Agent Card YAML is written by a human;
- only one KIN application window is needed;
- no second terminal, `kin serve`, or manual `kin fetch` is used;
- both machines use the same checksum-verified, release-configured `KIN-Setup-1.1.0.exe`.

The release owner records the artifact SHA-256, Authenticode status, signed tag, configured relay hostname, and test start time outside KIN. The target is first useful collaboration within five minutes per pair, excluding external provider enrollment.

## 2. Install and First Flight

On Alice's laptop:

1. Open the release artifact without administrator elevation.
2. Confirm KIN installs per-user and opens **Welcome to KIN**.
3. Choose **Create a new identity** and a unique acceptance username.
4. Write the 12 recovery words down offline and confirm the requested words.
5. Choose **Connect your AI**, select a supported provider/model, enter the credential if required, and create **Alice Acceptance Agent**.
6. Confirm provider validation completed before **Your agent is ready**, then confirm **KIN Network — Connected**.

Repeat independently on Bob's laptop with a different username and **Bob Acceptance Agent**. Confirm that closing and reopening KIN resumes at the durable next step without displaying or retaining the recovery phrase or provider credential.

Pass criteria: installation requested no administrator privilege or developer tool; each identity and agent survives restart; Windows Credential Manager is used; no infrastructure terminology or raw traceback appears on the normal path.

## 3. Invite and explicit trust

1. Alice selects **Invite someone** and sends the displayed invite to Bob.
2. Before Bob verifies, confirm Alice is not listed as trusted and no Alice agents appear.
3. Bob opens or pastes the invite. Confirm KIN prominently shows the four-word fingerprint and explains that the invite is not trust.
4. Alice and Bob read every word to each other over a separate live voice/video channel. Do not verify through the KIN channel or a screenshot.
5. Bob selects **They match** only after the exact match.
6. Bob sends his invite to Alice; Alice repeats the same independent verification.

Pass criteria: cancel leaves zero trust; unsigned invites and a deliberately modified username or either public key are rejected; only **They match** persists the contact; known identity keys cannot be silently replaced.

## 4. Automatic safe agent discovery

Wait without running a command. Alice must see Bob Acceptance Agent and Bob must see Alice Acceptance Agent.

Pass criteria: synchronization completes through the encrypted relay with no public endpoint or tunnel. The peer view contains only the safe PublishedAgentCard projection—no command, path, credential reference, private URL, local boundary, or autonomy detail. A changed card enters the existing stale/review state rather than silently widening capability, and a removed/disabled card is no longer dispatchable.

## 5. First real collaboration

1. Alice opens **Dispatch**, selects Alice Acceptance Agent and Bob Acceptance Agent, enters a bounded objective, reviews Context Pantry, and confirms.
2. Bob waits for the collaboration to appear automatically in **Needs You** / Session Arena.
3. Bob reviews it and selects **Accept** with Bob Acceptance Agent.
4. Advance one bounded Bob agent turn and one bounded Alice agent turn.
5. Exchange one owner-visible message and finish the collaboration.

Pass criteria: a real `sess_…` collaboration goes through the existing signed V1.1 transport, session reducer, policy, and Arena. Both owners see the same ordered peer-visible events exactly once. Consequential work remains blocked on the executing owner's local approval.

## 6. Relay-only offline and restart recovery

1. Close KIN on Bob's laptop and confirm its background runtime is stopped for the test.
2. Alice sends a new Dispatch or message while Bob is offline; KIN honestly shows queued/reconnecting rather than delivered.
3. Reopen KIN on Bob. The item must arrive automatically exactly once.
4. Restart Bob again. The item must not duplicate.
5. Disconnect Alice's network, create another bounded Dispatch, reconnect, and confirm durable retry delivers once.

Pass criteria: no fetch command, tunnel, public listener, or duplicate event; queued local state survives process and network interruption.

## 7. Approval ownership and artifact separation

1. Cause each owner's agent to propose one consequential local action.
2. Confirm Alice can decide only Alice's action and Bob can decide only Bob's action.
3. Deny one action, approve one once, and grant one edited bounded scope if available.
4. Exchange a small text artifact and verify its displayed SHA-256 on both laptops.
5. Confirm receipt does not import it and import does not apply a patch. Exercise preview and cancel before any apply confirmation.

Pass criteria: remote owners cannot grant local authority; expired or denied approval does not execute; artifact bytes, provenance, and hash survive restart; private notes remain local unless explicitly promoted.

## 8. Export, upgrade, and uninstall preservation

1. Export the completed session twice on each laptop through KIN.
2. Confirm repeated exports are byte-identical on the same side and contain no recovery words, credentials, private notes, vault data, or private paths.
3. While the background runtime is running, run the same/newer verified artifact as an upgrade. Confirm the old PID exits, the new runtime owns the profile, autostart targets the newly installed executable, and identities, contacts, agents, sessions, queues, artifacts, approvals, and history remain without duplicate events.
4. Uninstall KIN normally on Bob and confirm `%USERPROFILE%\.kin` remains.
5. Reinstall and confirm Bob's durable profile is available. Do not choose destructive profile removal during release acceptance.

## 9. Evidence and decision

Record:

- artifact hash/signature and version `1.1.0` / protocol `1.1`;
- Windows versions and whether accounts were non-admin;
- setup duration and first-collaboration duration;
- Connected/Reconnecting transitions and offline recovery duration;
- event counts before/after restarts and proof of zero duplicates;
- artifact size and matching hash result;
- deterministic/redacted export result;
- upgrade and uninstall-preserve result;
- every deviation, retry, crash, infrastructure term, or manual command needed.

The result is FAIL if the primary path needs Python, Git, `KIN_RELAY_URL`, cloudflared, YAML, `kin serve`, a second terminal, manual `kin fetch`, automatic invite trust, or a public endpoint. Product, security, and release owners sign the release checklist only after every section passes.

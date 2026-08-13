# Troubleshooting KIN V1.1

## KIN Network says Reconnecting or Offline

Leave KIN open or restart it from the Start menu. Signed outbound work stays in the local encrypted durable queue and retries automatically. Do not recreate the Dispatch: that can make a second collaboration.

If the state persists, open **Settings → Network** and use **Retry**. Advanced users can run `kin runtime status` and `kin doctor --plain`.

## An invite will not open

Ask the sender for a new complete `kin://pair/...` invite. KIN rejects oversized, malformed, unsupported, unsigned, signature-invalid, or checksum-mismatched invites before writing anything. The Network screen keeps this as a recoverable error with Retry and Cancel. Opening a valid signed invite still does not create trust; compare the fingerprint separately.

## The other person's agent is not visible

Confirm that both people completed fingerprint verification and each shows **KIN Network — Connected**. Safe PublishedAgentCards synchronize automatically through the encrypted mailbox. Private adapter configuration, commands, paths, URLs, credentials, boundaries, and autonomy rules are never synchronized.

## An agent says Needs key

Reconnect its provider from **Agents → Connect AI**. Credentials must be stored in Windows Credential Manager for the same signed-in Windows account that runs KIN. Never use `KIN_UNSAFE_TEST_KEYRING` outside isolated automated tests.

For Ollama, start the local service and pull the selected/default model yourself; KIN reports an unreachable endpoint or missing model and does not silently download it. For OpenAI/OpenRouter, correct authentication or provider/model selection before retrying. Failed validation does not create a ready agent.

## KIN will not start

Launch it from the Start menu. If the shortcut is missing, rerun the verified release artifact; upgrade preserves the profile. Security software may quarantine unsigned acceptance candidates, so official releases should be Authenticode-signed.

## Advanced diagnostics

Use `kin doctor --plain`, `kin runtime restart`, or the custom relay control under **Settings → Advanced → Network**. A public tunnel is never required for baseline use. Small terminals should be at least 80×24; advanced CLI users can select `--plain` or `--json`.

Incident reports must exclude recovery words, provider keys, private keys, private notes, plaintext session content, absolute private paths, and database files.

# Install KIN V1.1 on Windows

## Normal installation

Prerequisites: Windows 10 or 11, an ordinary signed-in user account, and internet access. Python, Git, PowerShell setup, administrator rights, and cloudflared are not prerequisites.

1. Download `KIN-Setup-1.1.0.exe` and `SHA256SUMS` from the signed V1.1 GitHub release.
2. Verify the published SHA-256 and publisher signature when one is supplied.
3. Open the executable.

KIN copies itself to `%LOCALAPPDATA%\KIN\app\1.1.0\KIN.exe`, creates per-user Start menu and `kin://` integration, enables a hidden same-user startup runtime that targets that installed executable (never the downloaded setup file), and opens First Flight. It does not install a machine service or request administrator privileges.

An unsigned candidate built from this branch is for acceptance only. Official release publication still requires the repository's trusted signed-tag gate and any required Windows Authenticode signature.

## Upgrade

Open the newer signed artifact. KIN stops the old same-user runtime, replaces the installed executable with bounded Windows sharing-violation retry, refreshes per-user integration, and starts the new runtime cleanly. Identity, contacts, keys, agents, sessions, queued envelopes, artifacts, approvals, history, and settings under `%USERPROFILE%\.kin` are preserved.

## Uninstall

Use **Uninstall KIN** from the Start menu or Windows Installed Apps. It stops the background runtime, removes application files, shortcuts, and URI integration, and preserves `%USERPROFILE%\.kin` by default.

Removing profiles is a separate destructive choice (`product-uninstall --remove-profiles`) and permanently removes identity and collaboration data. Back up recovery material first.

## Developer/source installation

The wheel, pinned requirements lock, `install.ps1`, pipx, editable install, and CLI launch paths remain supported for development and audit work. They are not the customer installation path.

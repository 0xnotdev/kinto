# Relay operator guide

This is an advanced self-hosting and release-operations guide. Normal users never configure a relay.

The relay is an untrusted directory and opaque encrypted mailbox, not an agent runtime. It never receives plaintext collaboration content, agent credentials, private AgentCards, or execution authority.

Install the `kin-relay` wheel in an isolated environment, keep Uvicorn on a private listener, and expose it through a production TLS reverse proxy:

```powershell
python -m venv .relay-venv
.\.relay-venv\Scripts\python -m pip install .\kin_relay-1.1.0-py3-none-any.whl
.\.relay-venv\Scripts\python -m uvicorn kin_relay.app:app --host 127.0.0.1 --port 8000
```

Use a stable real HTTPS hostname. Restrict filesystem and administrative access; rate-limit abusive traffic; monitor availability, disk, mailbox expiry, and invalid requests without logging bodies or ciphertext. Back up `relay.db` with SQLite's online backup API or while stopped. Restore tests must prove pending-envelope and ACK deletion semantics without duplicates.

For an official product build, pass the deployed URL to:

```powershell
.\scripts\build_release.ps1 -DefaultRelayUrl https://relay.your-real-domain.example
```

The build rejects empty, HTTP, loopback, credential-bearing, and known placeholder URLs. DNS, hosting credentials, and production deployment remain release-owner inputs; the repository does not claim that a managed relay is already live.

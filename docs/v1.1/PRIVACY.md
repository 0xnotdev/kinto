# Privacy model
Each node owns its local profile. Private keys, provider credentials, private
notes, local quality signals, unreviewed Context Pantry references, policy state,
and private peer-cost observations are local-only. A private note crosses the
boundary only when its exact text is confirmed and sent as a new signed message.
Private keys and provider credentials are accessed through the signed-in user's
approved OS credential backend; Settings reports only the safe backend name and
never displays a key, credential, recovery phrase, or sensitive path.

Peer-visible envelopes contain reviewed collaboration content, actor, timestamp,
protocol/schema version, content hash, and signature/provenance. The relay stores
opaque ciphertext plus the routing metadata required to deliver it. Relay
operators can observe sender/recipient mailbox identifiers, size, and timing, but
not plaintext.

KIN does not request or transmit raw chain-of-thought, hidden prompts,
credentials, or arbitrary local files. Export defaults exclude private notes and
applies deterministic redaction. Artifact import and patch application are
separate owner actions.

Pairing bootstrap binds the username, Ed25519 public key, X25519 public key, and
protocol version in a canonical Ed25519-signed structure. The directory likewise
requires fresh signed, replay-resistant ownership requests. Human out-of-band
fingerprint confirmation remains necessary before trust is written.

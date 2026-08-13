#!/usr/bin/env python3
"""Exercise product onboarding services in an isolated profile subprocess."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def _install_test_keyring() -> None:
    if os.environ.get("KIN_UNSAFE_TEST_KEYRING") != "1":
        raise RuntimeError("Product smoke keyring is allowed only under explicit test mode.")
    import keyring
    from kin.testing.insecure_memory_keyring import InMemoryTestKeyring

    keyring.set_keyring(InMemoryTestKeyring())


def main() -> None:
    _install_test_keyring()
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    bootstrap = subparsers.add_parser("bootstrap")
    bootstrap.add_argument("--username", required=True)
    bootstrap.add_argument("--agent-name", required=True)
    pairing = subparsers.add_parser("pair")
    pairing.add_argument("--invite", required=True)
    pairing.add_argument("--confirm", action="store_true")
    args = parser.parse_args()

    from kin.tui.first_flight import FirstFlightController

    profile_dir = Path.home() / ".kin" / "profiles" / args.profile
    # This process is already guarded by KIN_UNSAFE_TEST_KEYRING=1 above; the
    # injectable validator prevents CI from requiring a real multi-gigabyte
    # Ollama model while production First Flight always uses the real probe.
    controller = FirstFlightController(
        args.profile,
        profile_dir,
        provider_validator=lambda preset, secret, model: None,
    )
    if args.operation == "bootstrap":
        availability = controller.check_username_available(args.username)
        if availability:
            raise RuntimeError(availability.what_happened)
        phrase, indices = controller.prepare_identity_creation()
        words = phrase.split()
        error = controller.confirm_identity_creation(
            args.username, phrase, indices, [words[index] for index in indices]
        )
        # Deliberately erase the only in-process recovery material before any output.
        phrase = ""
        words = []
        if error:
            raise RuntimeError(error.what_happened)
        error = controller.connect_ai(
            "ollama", "ollama/llama3.1", "-", args.agent_name,
            "Product relay-only collaboration smoke agent",
        )
        if error:
            raise RuntimeError(error.what_happened)
        invite = controller.create_pairing_invite()
        state = controller.check_durable_state()
        print(json.dumps({
            "agent_id": args.agent_name.lower().replace(" ", "-"),
            "agent_ready": state["has_agents"], "identity_ready": state["has_identity"],
            "invite": invite, "profile": args.profile, "recovery_material_emitted": False,
        }, sort_keys=True))
        return

    prepared, fingerprint, error = controller.prepare_invite_pairing(args.invite)
    if error or prepared is None or fingerprint is None:
        raise RuntimeError(error.what_happened if error else "Invite preparation failed.")
    before = controller.check_durable_state()["contact_count"]
    if args.confirm:
        confirmation = controller.confirm_contact_pairing(prepared, fingerprint, fingerprint)
        if confirmation:
            raise RuntimeError(confirmation.what_happened)
    after = controller.check_durable_state()["contact_count"]
    print(json.dumps({
        "contact": prepared["username"], "fingerprint": fingerprint,
        "trust_after": after, "trust_before": before, "explicitly_confirmed": bool(args.confirm),
    }, sort_keys=True))


if __name__ == "__main__":
    main()

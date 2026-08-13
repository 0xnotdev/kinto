from __future__ import annotations

import argparse
import os
from pathlib import Path
from kin.runtime.supervisor import run_runtime


def main() -> int:
    if os.environ.get("KIN_UNSAFE_TEST_KEYRING") == "1":
        import keyring
        from kin.testing.insecure_memory_keyring import InMemoryTestKeyring

        keyring.set_keyring(InMemoryTestKeyring())
    parser = argparse.ArgumentParser(prog="kin.runtime")
    parser.add_argument("command", choices=["run"])
    parser.add_argument("--profile", default="default")
    parser.add_argument("--profile-dir", type=Path)
    args = parser.parse_args()
    profile_dir = args.profile_dir or (Path.home() / ".kin" / "profiles" / args.profile)
    return run_runtime(args.profile, profile_dir)


if __name__ == "__main__":
    raise SystemExit(main())

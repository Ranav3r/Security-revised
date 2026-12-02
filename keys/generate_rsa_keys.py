"""
generate_rsa_keys.py
=====================
Run this ONCE, on the RECEIVER's laptop only, before Run 3 of the demo:

    cd project_root
    python keys/generate_rsa_keys.py

It creates:
    keys/receiver_private.pem   <-- NEVER copy this anywhere. Keep it only
                                     on the receiver's laptop.
    keys/receiver_public.pem    <-- Copy this file to the SENDER's laptop
                                     (any method is fine -- it is public).

Do NOT regenerate the keys between the moment you copy the public key to
the sender and the moment you run Run 3, or the two sides will have
mismatched keys and decryption will fail.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import crypto_utils as crypto  # noqa: E402

HERE = os.path.dirname(__file__)
PRIVATE_PATH = os.path.join(HERE, "receiver_private.pem")
PUBLIC_PATH = os.path.join(HERE, "receiver_public.pem")

if __name__ == "__main__":
    if os.path.exists(PRIVATE_PATH):
        answer = input(f"{PRIVATE_PATH} already exists. Overwrite? [y/N] ")
        if answer.strip().lower() != "y":
            print("Cancelled.")
            raise SystemExit(0)

    crypto.rsa_generate_keypair(PRIVATE_PATH, PUBLIC_PATH)
    print("RSA-2048 key pair generated:")
    print(f"  Private key (keep secret, receiver only): {PRIVATE_PATH}")
    print(f"  Public key  (copy to the sender's laptop): {PUBLIC_PATH}")

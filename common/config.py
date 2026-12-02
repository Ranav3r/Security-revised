"""
config.py
=========
Central place for every value that must be IDENTICAL across the three
laptops (IP addresses, ports, and the static demo key). Edit the IP
addresses here before each run -- do NOT hard-code them separately inside
sender.py / mitm.py / receiver.py, so there is only one place to get wrong.

This mirrors "Setting_of_Project_Implementation.pdf" (Part III), which
uses a fixed port (12347) and explicit IPs for each laptop.
"""

# ---------------------------------------------------------------------
# EDIT THESE FOUR LINES before every run (get the real IPs with
# `ipconfig` on Windows or `ip addr` / `ifconfig` on Mac/Linux).
# ---------------------------------------------------------------------
SENDER_IP = "10.10.165.237"     # Laptop A (User A / sender) -- informational only
MITM_IP = "10.10.165.238"       # Laptop B (User C / the "man in the middle")
RECEIVER_IP = "10.10.165.239"   # Laptop C (User B / the real destination / guest)

# Ports: the sender ALWAYS connects to the MITM's listening port, and the
# MITM ALWAYS relays on to the receiver's listening port. This is what
# physically puts the MITM "in the middle" of the conversation, exactly
# as described in your project brief.
PORT_SENDER_TO_MITM = 12347
PORT_MITM_TO_RECEIVER = 12348

# ---------------------------------------------------------------------
# Static ("weak") shared AES key used for Run 1 and Run 2 of the demo.
# In real life a key would never be hard-coded like this -- that is
# EXACTLY the point: it represents a careless deployment where the key
# has effectively "leaked" to everyone, including the attacker (User C).
# 32 bytes = AES-256. Change it to any 32 bytes you like; all three
# laptops must use the SAME value.
# ---------------------------------------------------------------------
STATIC_DEMO_KEY = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

assert len(STATIC_DEMO_KEY) == 32, "STATIC_DEMO_KEY must be exactly 32 bytes (AES-256)"

# ---------------------------------------------------------------------
# File paths for RSA keys (Run 3, secure mode). Generate these ONCE on
# the receiver's laptop with:  python keys/generate_rsa_keys.py
# then copy receiver_public.pem to the sender's laptop (e.g. by email,
# USB stick, or any channel -- a public key is allowed to travel in the
# open, that's the whole point of asymmetric cryptography).
# ---------------------------------------------------------------------
RECEIVER_PRIVATE_KEY_PATH = "keys/receiver_private.pem"
RECEIVER_PUBLIC_KEY_PATH = "keys/receiver_public.pem"

# Socket buffer size for reading raw TCP bytes.
SOCKET_BUFFER = 8192

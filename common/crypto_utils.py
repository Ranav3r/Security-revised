"""
crypto_utils.py
================
CS 401 Course Project - Secure Real-Time Audio Communication
Core cryptography module.

This module implements the THREE cryptographic layers used by the project,
applied in sequence (as required by the official project rubric:
"combination of 3 cryptography algorithms in sequential layers"):

    Layer 1 (Key exchange / asymmetric)  -> RSA-2048 with OAEP padding
    Layer 2 (Bulk data confidentiality)  -> AES-256 in CTR mode   <-- MAIN
                                             cipher chosen per the doctor's
                                             instruction ("use ONE technique
                                             from RSA / DES / AES"). AES is
                                             chosen because it is the only
                                             one of the three that is both
                                             SECURE and FAST ENOUGH for
                                             real-time audio (RSA is far too
                                             slow to encrypt a continuous
                                             audio stream directly, and DES's
                                             56-bit key is considered broken
                                             -- see the Week 5 DES notes).
    Layer 3 (Integrity / authentication) -> HMAC-SHA256 (Chapter 8)

Why this combination?
----------------------
This exact design (RSA for key exchange + AES for the data + a hash-based
check) is literally what your own project reference document
("Setting_of_Project_Implementation.pdf", Part II, Section 3.1) recommends:
    "Audio is ... encrypted using symmetric encryption (e.g., AES). The
     symmetric key is ... distributed securely via asymmetric encryption
     (e.g., RSA ...)."
So it satisfies BOTH:
  - the doctor's verbal instruction (pick ONE main technique -> AES), and
  - the official written rubric's "Combination of three algorithms, well
    designed models with strong security relevance" (Excellent band).

If your doctor confirms that only ONE algorithm is required, you can run
the whole project in "WEAK / STATIC KEY" mode (see below) and simply not
mention the RSA / HMAC layers -- the AES encryption/decryption is 100%
self-contained and does not require them.

Two operating modes
--------------------
1. STATIC KEY mode ("weak", used in Run 1 and Run 2 of the demo):
   Sender, MITM and Receiver all share ONE pre-shared AES key (written in
   a local file, exactly like a careless real-world deployment). This is
   intentionally insecure: if an attacker (User C) obtains this file (or
   guesses/leaks the key), they can decrypt and even tamper with the
   stream. This models:
       Run 1 - Passive hacking  (MITM decrypts & listens, does NOT alter)
       Run 2 - Active hacking   (MITM decrypts, ALTERS the audio, forwards)

2. RSA-SECURED mode ("secure", used in Run 3 of the demo):
   The receiver generates an RSA key pair ONCE (see keys/ folder). At the
   start of every session the sender generates a brand-new random AES
   session key, encrypts it with the receiver's RSA PUBLIC key, and sends
   the wrapped key over the socket. Only the holder of the matching RSA
   PRIVATE key (the real receiver) can unwrap it. Even if User C (MITM)
   is sitting on the wire and captures the wrapped key, they cannot
   recover the AES session key, so they cannot decrypt (or meaningfully
   tamper with) the audio. This is the "sender and receiver use different
   keys [than the attacker]" scenario your doctor described as Run 3.

All functions are unit-tested in tests/test_crypto.py.
"""

from __future__ import annotations

import os
import hmac as _hmac_stdlib
import hashlib
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
AES_KEY_SIZE = 32          # AES-256
NONCE_SIZE = 16            # one AES block, used as the CTR nonce/IV
HMAC_SIZE = 32             # SHA-256 digest size
RSA_KEY_SIZE = 2048

# --------------------------------------------------------------------------
# Layer 2: AES-256-CTR  (the MAIN, doctor-mandated technique)
# --------------------------------------------------------------------------

def generate_aes_key() -> bytes:
    """Generate a fresh random 256-bit AES key."""
    return os.urandom(AES_KEY_SIZE)


def aes_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt one chunk of audio with AES-256-CTR.

    A brand-new random 16-byte nonce is used for EVERY chunk. This is
    important: CTR mode becomes insecure if the same (key, nonce) pair is
    ever reused, and audio chunks are sent independently over the network
    (and may even be re-ordered or dropped), so each chunk must be
    self-contained.

    Returns: (nonce, ciphertext)
    """
    nonce = os.urandom(NONCE_SIZE)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return nonce, ciphertext


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Decrypt one chunk of audio with AES-256-CTR. Inverse of aes_encrypt."""
    decryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


# --------------------------------------------------------------------------
# Layer 3: HMAC-SHA256  (integrity / tamper detection)
# --------------------------------------------------------------------------

def hmac_tag(key: bytes, data: bytes) -> bytes:
    """Compute an HMAC-SHA256 tag over `data` using `key`."""
    return _hmac_stdlib.new(key, data, hashlib.sha256).digest()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    """
    Verify an HMAC-SHA256 tag in constant time.
    Returns True if the data was NOT tampered with, False otherwise.
    """
    expected = hmac_tag(key, data)
    return _hmac_stdlib.compare_digest(expected, tag)


# --------------------------------------------------------------------------
# Layer 1: RSA-2048 / OAEP  (secure key exchange)
# --------------------------------------------------------------------------

def rsa_generate_keypair(private_path: str, public_path: str) -> None:
    """
    Generate a fresh RSA-2048 key pair and save it to two PEM files.
    Run this ONCE on the receiver's laptop before Run 3 (see keys/README.md).
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    public_key = private_key.public_key()

    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    with open(public_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


def rsa_load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def rsa_load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def rsa_wrap_key(public_key, aes_key: bytes) -> bytes:
    """Encrypt (wrap) an AES session key with an RSA PUBLIC key."""
    return public_key.encrypt(aes_key, _oaep())


def rsa_unwrap_key(private_key, wrapped_key: bytes) -> bytes:
    """Decrypt (unwrap) an AES session key with an RSA PRIVATE key."""
    return private_key.decrypt(wrapped_key, _oaep())


# --------------------------------------------------------------------------
# Wire format helpers
# --------------------------------------------------------------------------
# Every audio packet sent on the socket has this layout:
#
#   [4 bytes: total length N] [16 bytes: nonce] [32 bytes: HMAC tag] [N-48 bytes: ciphertext]
#
# Sending the length first lets the receiver read EXACTLY one packet at a
# time over a TCP stream (TCP has no built-in message boundaries).

def pack_packet(nonce: bytes, tag: bytes, ciphertext: bytes) -> bytes:
    body = nonce + tag + ciphertext
    return struct.pack("!I", len(body)) + body


def unpack_packet(body: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = body[:NONCE_SIZE]
    tag = body[NONCE_SIZE:NONCE_SIZE + HMAC_SIZE]
    ciphertext = body[NONCE_SIZE + HMAC_SIZE:]
    return nonce, tag, ciphertext


def recv_exact(sock, n: int) -> bytes:
    """Read exactly n bytes from a TCP socket (handles partial reads)."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before expected data arrived")
        buf += chunk
    return buf


def recv_packet(sock) -> bytes:
    """Read one full length-prefixed packet body from a TCP socket."""
    header = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    return recv_exact(sock, length)

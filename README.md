# Secure Live Voice Transmission (CS401 Project)

A Python project that streams live microphone audio over TCP between three programs:
a **sender**, a **receiver**, and a **man-in-the-middle (MITM)** relay that sits between
them. It shows what an attacker in the middle can do when the encryption key is weak,
and how an RSA-exchanged session key plus message authentication stops them.

For use in an isolated lab only. See [Lab use only](#lab-use-only).

## How it works

Audio always travels **sender → MITM → receiver**. The sender connects to the MITM's
address, and the MITM forwards everything to the real receiver.

| Role     | Program                | Job                                                    |
| -------- | ---------------------- | ------------------------------------------------------ |
| Sender   | `sender/sender.py`     | Captures the microphone, encrypts each chunk, sends it |
| MITM     | `mitm/mitm.py`         | Relays traffic, optionally listening or altering it    |
| Receiver | `receiver/receiver.py` | Verifies, decrypts and plays the audio                 |

In our lab setup the sender connects to the MITM on port `12347`, and the MITM forwards
to the receiver on port `12348`.

### Two modes

- **Weak mode (`--mode weak`)**: sender, MITM and receiver all use one static key from
  `common/config.py`. This models a leaked or badly managed key. Anyone with the key can
  decrypt and forge audio.
- **Secure mode (`--mode secure`)**: the sender makes a fresh random AES key for each
  session and encrypts it with the receiver's RSA public key. Only the receiver's private
  key can unwrap it, so the MITM cannot decrypt, and any tampering is detected.

Sender and receiver must use the **same mode**. The receiver rejects the connection if
they differ.

### Cryptography

- **AES-256-CTR** encrypts each audio chunk, with a fresh random nonce per chunk.
- **HMAC-SHA256** authenticates each packet over `sequence || nonce || ciphertext`.
- **RSA-2048 with OAEP** wraps the AES session key in secure mode.

Each packet on the wire is:

```
[4 bytes length][16 bytes nonce][8 bytes sequence][32 bytes HMAC][ciphertext]
```

The receiver applies these rules to every packet:

- A packet with an invalid HMAC is rejected and never changes the sequence state.
- Sequence numbers start at 1. A repeated or out-of-order packet is dropped.
- Gaps in the sequence are accepted and logged.
- Packet lengths are bounded, so a peer cannot make the receiver buffer huge messages.

## Setup

You need Python 3.11, a microphone and speakers, and either three computers on the same
network or one computer for local testing.

1. Install the dependencies on every computer:

   ```
   pip install -r requirements.txt
   ```

   If PyAudio fails to install on Windows, try `pip install pipwin` and then
   `pipwin install pyaudio`.

2. Set the IP addresses and ports for your network in `common/config.py` on every
   computer (use `ipconfig` on Windows or `ip addr` on Linux/macOS to find them).

3. **Secure mode only.** On the receiver's computer, generate the RSA key pair once:

   ```
   python keys/generate_rsa_keys.py
   ```

   This creates `keys/receiver_private.pem` and `keys/receiver_public.pem`.
   - Keep `receiver_private.pem` on the receiver's computer only.
   - Copy `receiver_public.pem` into the `keys` folder on the sender's computer. It is
     public, so any transfer method is fine.
   - Do not regenerate the keys after copying, or the sender and receiver will hold
     mismatched keys.

## Running

Start the programs in this order: **receiver, then MITM, then sender.** Run each command
from the project root. On Windows you can use `py` instead of `python`.

### Weak mode

```
# Receiver
python receiver/receiver.py --mode weak

# MITM
python mitm/mitm.py --attack passive

# Sender
python sender/sender.py --mode weak
```

Weak mode needs no fingerprint.

### Secure mode

Secure mode needs the receiver's **public-key fingerprint**, so the sender can check it
is encrypting to the real receiver and not to a key an attacker swapped in.

1. Start the receiver in secure mode:

   ```
   python receiver/receiver.py --mode secure
   ```

   When it starts, it prints a line of 64 hex characters:

   ```
   [RECEIVER] My RSA public key fingerprint (SHA-256):
   [RECEIVER]   <64 hex characters>
   ```

2. Start the MITM:

   ```
   python mitm/mitm.py --attack passive
   ```

3. Start the sender with the fingerprint, in quotes:

   ```
   python sender/sender.py --mode secure --receiver-fingerprint "<64 hex characters>"
   ```

Notes on the fingerprint:

- It is required in secure mode. Without it the sender exits with an error.
- Upper or lower case, and colons between byte pairs, are accepted.
- Before connecting, the sender compares the fingerprint with `keys/receiver_public.pem`.
  If it is missing, malformed or does not match, the sender prints an error and exits
  **without connecting**.
- The fingerprint stays the same until you regenerate the RSA keys.
- Pass it to the sender over a channel the MITM cannot alter (read it aloud, or use a
  separate trusted channel). If it travels over the connection the attacker controls,
  the check protects nothing.

### MITM options

The MITM takes an `--attack` option:

- `none`: plain relay with no attack. Useful to check the network setup first.
- `passive`: the MITM listens and forwards the audio unchanged.
- `active`: the MITM alters the audio before forwarding it.

In secure mode the MITM sees only the encrypted session key, so it cannot decrypt the
audio. If it alters packets, the receiver's HMAC check rejects them and plays silence
instead.

### Stopping

Press `Ctrl+C` on the sender first, then the MITM, then the receiver. The receiver exits
after one session, so restart it before each new run.

## Tests

```
python tests/test_crypto.py
python tests/test_integration.py
```

- `tests/test_crypto.py`: 35 unit tests for encryption, HMAC, packet framing, packet
  acceptance rules, handshake validation and fingerprint checks.
- `tests/test_integration.py`: 10 tests that run the full sender, MITM and receiver
  pipeline over local sockets with synthetic audio.

These tests do not use a real microphone or three computers. They do not replace the
live three-computer test.

## Troubleshooting

| Problem                                                     | Likely cause                                                                                                                                    |
| ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `FileNotFoundError` for `receiver_public.pem` on the sender | The public key was not copied into the sender's `keys` folder                                                                                   |
| Sender: `receiver fingerprint MISMATCH`                     | The fingerprint does not belong to the public key on the sender. Re-copy `receiver_public.pem` and copy the fingerprint printed by the receiver |
| Sender: `a receiver fingerprint is required`                | Add `--receiver-fingerprint "<64 hex characters>"` in secure mode                                                                               |
| Receiver: `mode mismatch`                                   | Sender and receiver use different `--mode` values                                                                                               |
| Receiver: `RSA unwrap failed`                               | The sender used a different public key than the receiver's private key                                                                          |
| Sender cannot connect                                       | Check the IPs and ports in `common/config.py`, and that the receiver and MITM started first                                                     |

## Project layout

```
common/
    crypto_utils.py    AES, HMAC, RSA, packet format, fingerprint helpers
    audio_io.py        microphone, speaker and WAV file helpers
    config.py          IPs, ports, static demo key, key file paths
sender/sender.py
mitm/mitm.py
receiver/receiver.py
keys/generate_rsa_keys.py
gui.py
tests/
    test_crypto.py
    test_integration.py
logs/                  recorded .wav files and run output
```

## Status and known limitations

- **Done and tested:** the crypto layers, sequence numbers with replay and out-of-order
  handling, handshake validation, mode-mismatch rejection, and mandatory fingerprint
  verification in secure mode.
- **Still in progress:** the MITM demonstrations (a passive MITM that plays the decrypted
  audio, and an active MITM that keeps the sender's voice), network discovery, a full
  three-computer acceptance test, and the GUI.
- `gui.py` has not been updated for the secure-mode fingerprint. Use the command line for
  secure mode for now.
- The sender prints a raw connection error if the receiver rejects its handshake.

## Lab use only

This project is an educational security demonstration. Run it only on computers and a
network that you own or have permission to use. The MITM is placed in the path on purpose
by configuration. It is not a stealth attack, and it must not be pointed at networks or
people you do not have permission to test.

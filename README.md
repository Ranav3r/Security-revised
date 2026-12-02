# CS 401 Course Project — Secure Real-Time Audio Communication with MITM Cryptanalysis

**Chosen technique (per the doctor's instruction — one of RSA / DES / AES): AES-256** for the
audio stream itself. RSA-2048 and HMAC-SHA256 are added as two thin, optional extra layers
(key exchange and integrity) so the project also satisfies the official written rubric's
"combination of 3 cryptography algorithms in sequential layers" and the "Cryptoanalysis
(MITM): Passive / Active Hacking" marks.

This exact design — "AES for the audio, RSA to distribute the AES key" — is literally
recommended in your own course reference document (`Setting_of_Project_Implementation.pdf`,
Part II §3.1), so it matches both what the doctor said and the official material. It is also
the architecture used in published hybrid-PKI VoIP encryption schemes (see `docs/` References).

This version additionally covers the doctor's three verbal extras: a live/offline voice-cloning
impersonation mode, a cryptanalytic RSA-factoring attack, and local-subnet IP discovery without
pre-configuring addresses. See **Section 9** below for the full rundown and ethical/legal scope
notes before you run any of it.

---

## 1. What you are building

Three people, three laptops, one scenario:

| Role | Who | Laptop | Program |
|---|---|---|---|
| **User A — Sender** | Team member 1 | Laptop A | `sender/sender.py` |
| **User C — Man-in-the-Middle (attacker)** | Team member 2 | Laptop B (physically in the middle) | `mitm/mitm.py` |
| **User B — Receiver ("guest")** | Anyone from class | Laptop C | `receiver/receiver.py` |

Audio always flows **A → B (the MITM's laptop) → C**: the sender always connects to the
MITM's IP/port, and the MITM relays onward to the real receiver. This is how the "network of
3 clients: source, MITM, destination" from the grading sheet is realized without needing
ARP spoofing (which is unreliable/blocked on most campus Wi-Fi) — the MITM is placed in the
path at the **application layer**, exactly as drawn in your own reference PDF's network
diagrams. (Discovering the receiver's IP without hard-coding it is handled separately —
see `network_discovery.py` in Section 9.)

## 2. The demonstration runs

| Run | Key setup | MITM behaviour | What it proves | Rubric item |
|---|---|---|---|---|
| **Run 1** | Static shared key (`--mode weak`) | `--attack passive`: decrypts & listens, forwards **unchanged** | An attacker who has the key can silently eavesdrop and the receiver never notices | Cryptoanalysis — Passive Hacking (2 marks) |
| **Run 2** | Static shared key (`--mode weak`) | `--attack active`: decrypts, **mutes/alters** the audio, re-encrypts, forwards | An attacker who has the key can also **tamper** with the conversation undetected | Cryptoanalysis — Active Hacking (4 marks) |
| **Run 3** | Fresh RSA-exchanged session key (`--mode secure`) | `--attack passive` **or** `--attack active` | The MITM only sees the RSA-wrapped key and cannot recover it, so it **cannot** decrypt; and if it tries to tamper blindly, the receiver's HMAC check **rejects** the forged chunk | Shows the fix / "sender and receiver use different keys [than the attacker]" |
| **Run 4** (extra) | N/A — standalone script | `cryptanalysis/factor_rsa.py` factors a deliberately small RSA modulus | Direct cryptanalysis of the key-exchange math itself; shows why the real project uses 2048-bit keys | Doctor's "yafu/quadratic sieve" request |
| **Run 5** (extra) | Static shared key (`--mode weak`) | `--attack voice_clone`: substitutes audio in the **sender's own cloned voice** instead of mute/noise | A richer Active Hacking result: the forged message defeats a human listener, not just the HMAC check | Doctor's "voice and tone of the sender" request |

You can also run `--attack none` first as a Run 0 sanity check (plain relay, no attack at
all) to prove the network setup itself works before you demonstrate any attack.

## 3. One-time setup (do this BEFORE the live demo)

On **all three laptops**:
```bash
pip install -r requirements.txt
```
(Windows PyAudio install issues: `pip install pipwin` then `pipwin install pyaudio`.)

On the **receiver's laptop only** (once):
```bash
python keys/generate_rsa_keys.py
```
This creates `keys/receiver_private.pem` (keep it only here) and
`keys/receiver_public.pem` (copy this one file to the **sender's** laptop, into the same
`keys/` folder, by USB stick/email/AirDrop/etc. — it is public, so this is safe).

On the **MITM laptop only**, if you want Run 5 (voice cloning):
```bash
pip install TTS   # needs Python 3.9-3.11; see voice_clone/synthesize.py
```
and, only if attempting the **live** voice-clone mode, set up a real-time voice-converter
and virtual audio cable — see `voice_clone/README.md`.

Edit `common/config.py` on **all three laptops** with the real IP addresses of the day
(use `ipconfig` on Windows or `ip addr` on Mac/Linux), or use `network_discovery.py` on the
MITM laptop to find the receiver automatically once you're on the right network (Section 9).

## 4. Running the live demo

**Start the programs in this order** (receiver first, then MITM, then sender — exactly like
`Setting_of_Project_Implementation.pdf` describes for a normal client/server pair, extended
to three hops):

### Run 1 — Passive hacking (weak/static key)
```bash
# Laptop C (receiver):
python receiver/receiver.py --mode weak

# Laptop B (MITM):
python mitm/mitm.py --attack passive

# Laptop A (sender):
python sender/sender.py --mode weak
```
Talk into Laptop A's microphone for about a minute. You should hear your voice played back
on **both** Laptop B (the eavesdropping attacker) and Laptop C (the real receiver), and the
audio on both should sound identical and un-corrupted. Afterwards, compare
`logs/sender_original_weak.wav`, `logs/mitm_eavesdropped_run1.wav` and
`logs/receiver_output_weak.wav` — they should be virtually identical.

### Run 2 — Active hacking (weak/static key)
Same three commands, but change the MITM line to:
```bash
python mitm/mitm.py --attack active
```
This time the receiver will hear **muted/corrupted** audio (`tamper()` in `mitm/mitm.py` is
currently set to "noise" — mute/reverse are also provided), while the sender's own original
recording (`logs/sender_original_weak.wav`) still has the real voice.

### Run 3 — Secure mode (RSA-exchanged key defeats the MITM)
Make sure `keys/receiver_public.pem` exists on the sender's laptop (copied in step 3 above)
and `keys/receiver_private.pem` exists on the receiver's laptop.
```bash
# Laptop C (receiver):
python receiver/receiver.py --mode secure

# Laptop B (MITM) — try either:
python mitm/mitm.py --attack passive
python mitm/mitm.py --attack active

# Laptop A (sender):
python sender/sender.py --mode secure
```
The receiver hears the **correct, unmodified** audio regardless of what the MITM tries —
with `--attack passive`, no eavesdropped `.wav` is produced at all; with `--attack active`,
the MITM's blind bit-flipping is caught by the receiver's HMAC check (watch for
`!! INTEGRITY CHECK FAILED ... Rejecting it`).

### Run 4 — RSA factoring attack (standalone, Section VII-D of the report)
```bash
python cryptanalysis/factor_rsa.py --bits 40
```
Re-run with `--bits 48/56/64` and record the timings. Never point this at the real 2048-bit
project keys — it is not feasible, and that infeasibility is the point of the demo.

### Run 5 — Voice-cloning impersonation (Section VII-E of the report)
Offline step, once, before the demo (use a recording the sender consented to, such as `logs/sender_original_weak.wav`):
```bash
python voice_clone/synthesize.py --reference logs/sender_original_weak.wav --text "This is a test message from the sender." --output logs/cloned.wav
```
Then on the MITM laptop:
```bash
# simpler, recommended first:
python mitm/mitm.py --attack voice_clone --voice-source file

# or, only once the real-time setup in voice_clone/README.md is tested:
python mitm/mitm.py --attack voice_clone --voice-source live --mic-device-index <N>
```
State explicitly in your report and discussion which mode you actually used for the recorded
demo. **Read the ethics note in Section 9 before running this.**

## 5. Testing (for the rubric's "S/W Testing" item)

```bash
python -m unittest tests/test_crypto.py -v        # 11 unit test cases
python -m unittest tests/test_integration.py -v    # 5 integration test cases (all 3 core runs)
```
Both suites currently **pass 100%** (16/16). Take a screenshot of the terminal output for
your report/PPT — this is your evidence for "Unit test ≥ 5 cases" and "Integration Test".
Runs 4 and 5 are standalone scripts (not socket services), so their own printed output is
their test evidence — see Section 4 above.

The **Final User Acceptance Test** is the live 3-laptop demo itself (Section 4) with
a real ~1-minute voice message; record screen + audio on all three laptops as evidence.

## 6. GUI (rubric: "GUI [2 Marks]")

```bash
python gui.py
```
Pick a role (Sender / MITM / Receiver), the mode/attack (MITM now includes `voice_clone`),
the IP and port, then press **Start**. For `voice_clone`, also set "Voice source" (live/file),
and either the mic device index (live) or the fake-message `.wav` path (file). Buttons are
also provided to run the unit tests, the integration tests, generate the RSA keys, list audio
devices (for finding your virtual-cable index), run the RSA-factoring demo, and discover the
receiver's IP on the local subnet — without typing anything in a terminal.

## 7. Project folder structure

```
project_root/
├── common/
│   ├── crypto_utils.py     # AES-256-CTR, HMAC-SHA256, RSA-2048/OAEP, wire format
│   ├── audio_io.py         # PyAudio microphone/speaker + device listing + WAV file writer
│   └── config.py           # IPs, ports, static demo key, RSA key paths (EDIT THIS)
├── sender/sender.py        # User A
├── mitm/mitm.py            # attacker — includes --attack voice_clone
├── receiver/receiver.py    # User B
├── keys/
│   ├── generate_rsa_keys.py
│   ├── receiver_private.pem   (generated; receiver's laptop only)
│   └── receiver_public.pem    (generated; copy to sender's laptop)
├── cryptanalysis/
│   └── factor_rsa.py       # Run 4: RSA-factoring cryptanalysis demo
├── voice_clone/
│   ├── synthesize.py       # Run 5 offline step: builds the cloned-voice clip
│   ├── player.py           # Helper: loops the clip as audio_io-sized chunks
│   ├── devices.py          # Finds your virtual-cable device index
│   └── README.md           # Full live voice-clone setup
├── network_discovery.py    # Finds the sender's/receiver's IP without it being pre-configured
├── tests/
│   ├── test_crypto.py          # 11 unit tests
│   └── test_integration.py     # 5 integration tests (full socket pipeline)
├── logs/                   # .wav recordings + run logs are written here
├── gui.py
├── requirements.txt
└── README.md (this file)
```

## 8. Why this design earns full marks against the rubric

| Rubric criterion | How this project addresses it |
|---|---|
| Related article(s) [1] | See `docs/` IEEE report — References section: hybrid PKI/AES VoIP scheme [1] and MITM attack survey [2] |
| Cryptography Models [2–3] | Three distinct, correctly-implemented algorithms in sequence: RSA-2048 (key exchange) → AES-256-CTR (confidentiality) → HMAC-SHA256 (integrity) |
| GUI [2] | `gui.py` (Tkinter), now covering all five runs |
| Unit test ≥5 cases [1] | 11 passing cases in `tests/test_crypto.py` |
| Integration Test [2] | 5 passing end-to-end socket pipeline cases in `tests/test_integration.py` |
| Final User Acceptance Test, 3 laptops, ~1 min voice [1] | Section 4 above — live demo script, exact commands |
| Passive Hacking [2] | Run 1, with `logs/mitm_eavesdropped_run1.wav` as evidence |
| Active Hacking [4] | Run 2 (tamper, undetected), Run 5 (voice-clone impersonation, undetected), and the Run 3/Run 4 mitigations/attacks for contrast |
| PowerPoint [2] | Slide deck for submission (not stored in this repo). Architecture figure: `docs/architecture_diagram.png` |
| IEEE documentation [2] | Report for submission (not stored in this repo) |
| Submission time [1] | Submit early — up to you |

## 9. Honesty / limitations / scope — read before the live demo

- The "MITM" here is placed **in the path intentionally** by configuration (the sender is
  told to connect to the attacker's IP), not by a stealth technique like ARP spoofing or DNS
  spoofing. `network_discovery.py` only finds a host that is already reachable on a subnet the
  MITM laptop is already connected to (a plain TCP connect scan, like `nmap`) — it does not
  crack any password or get you onto a network you are not already on.
- **Network access:** join a test network your team already controls. `network_discovery.py`
  only looks for an open project port on that subnet. It does not obtain Wi-Fi credentials
  and must not be aimed at campus, shared, or production networks.
- **Voice cloning (Run 5):** only ever clone a voice with that person's explicit, informed
  consent — in this project, your own teammate's voice, recorded specifically for this demo.
  Say this in your report. Do not use `voice_clone/` on anyone else's voice, live or offline.
- The static demo key is hard-coded for Runs 1–2 **on purpose**, to model a real-world key
  leak/weak deployment, not because AES itself is weak.
- The RSA-factoring attack (Run 4) only succeeds against a deliberately small, toy key — it is
  not evidence of any weakness in the project's real 2048-bit keys, and should never be
  pointed at them.
- UDP broadcast (1-to-many) is described in your reference PDF as an alternative topology;
  this implementation uses TCP point-to-point relaying for reliability and simplicity, which
  is explicitly listed as an acceptable option in the same document.

# Voice-clone demo (offline XTTS, file-based)

An extra demo on top of the active MITM attack: instead of muting, reversing
or adding noise to the sender's audio, the MITM substitutes a message
synthesized in the **sender's own voice**, cloned offline from a short
reference recording. It shows why voice alone is not a secure way to verify
who sent a message.

This demo requires **weak mode**, for the same reason `--attack active`
does: the MITM needs the AES key to re-encrypt and re-sign the substituted
audio with a valid HMAC the receiver will accept.

## How it works

1. **Before the live demo, offline:** `voice_clone/synthesize.py` takes a
   short reference recording of the sender's voice and a new sentence the
   sender never actually said, and uses Coqui's XTTS-v2 model to render
   that sentence in the sender's voice, saved to a WAV file
   (`logs/cloned.wav` by default).
2. **During the live demo:** `mitm/mitm.py --attack voice_clone
--voice-source file` loads that WAV with `voice_clone/player.py` and
   feeds it into the pipeline chunk-for-chunk, in the exact size/format the
   live microphone would (`common/audio_io.py`: mono, 16 kHz, 16-bit PCM,
   2048-sample chunks) -- so it goes through the same
   decrypt → tamper → re-encrypt → re-sign → forward path as `--attack
active`, just with a pre-rendered clip standing in for the tamper step.
3. The receiver hears the substituted sentence, authenticated with a valid
   HMAC, in what sounds like the sender's own voice.

This is **offline, file-based cloning** -- the sentence is rendered once
before the demo, not generated live as someone speaks. See
["live" voice source](#the---voice-source-live-option-not-a-cloning-path)
below for why that isn't the same thing.

## Two machines, two environments

Rendering the clip and running the MITM attack have very different
dependencies, and don't need to happen on the same machine:

- **The machine that renders the clip** needs the separate TTS environment
  described below (`tts_env`, Python 3.9-3.11, Coqui TTS and its
  dependencies -- several hundred MB, plus a ~1-2 GB model download on
  first use). This can be done on any machine ahead of time; it does not
  have to be the MITM laptop.
- **The MITM laptop** only needs the project's normal environment --
  `pip install -r requirements.txt` (`cryptography`, `pyaudio`) -- plus a
  copy of the resulting `logs/cloned.wav`. It does not need Coqui TTS,
  PyTorch, or any of the TTS environment installed.

## Setup (the TTS environment)

Only needed on whichever machine will run `synthesize.py`.

```
python -m venv tts_env
source tts_env/bin/activate        # Windows: tts_env\Scripts\activate
pip install --no-deps -r voice_clone/requirements-tts.txt
```

Use `--no-deps`. `requirements-tts.txt` is a fully-pinned dependency list
(every package, including transitive dependencies, already pinned to an
exact version) -- without `--no-deps`, pip's normal dependency resolver
re-checks and can re-resolve those versions against each package's own
declared constraints, which causes conflicts/errors on this stack. With
`--no-deps`, pip installs exactly the pinned versions in the file with no
re-resolution.

`requirements-tts.txt` pins `coqui-tts==0.28.0` with CPU-only
`torch`/`torchaudio` wheels (`--extra-index-url
https://download.pytorch.org/whl/cpu`). This needs Python 3.9-3.11 --
not the same interpreter as the rest of the project if that one is on a
newer version. The first run of `synthesize.py` downloads the XTTS-v2
model (~1-2 GB).

## Running

1. **Offline, once, in the TTS environment:**

   ```
   python voice_clone/synthesize.py \
       --reference logs/sender_original_weak.wav \
       --text "The sentence the sender never actually said." \
       --output logs/cloned.wav
   ```

   - `--reference`: a clean ~10-20s WAV recording of the real sender's
     voice. An earlier run's `logs/sender_original_weak.wav` works, or
     record a fresh clean sample.
   - `--text`: the new sentence to render in that voice.
   - `--output`: defaults to `logs/cloned.wav` if omitted.
   - `--language`: defaults to `en`.

   Copy the resulting WAV to the MITM laptop if it was rendered elsewhere.

2. **On the MITM laptop, in the project's normal environment:**

   ```
   python mitm/mitm.py --attack voice_clone --voice-source file --clip logs/cloned.wav
   ```

   `--clip` defaults to `logs/cloned.wav`, so it can be omitted if the file
   is already there. `--voice-source file` is what makes this the
   file-based path; see the next section for why `--voice-source live`
   (the flag's actual default) is not the same thing.

   `mitm.py` exits with an error (and prints the `synthesize.py` command
   above) if the clip doesn't exist yet.

3. **From the GUI:** pick role **MITM (attacker)**, mode **voice_clone**,
   set **Voice source** to `file`, and enter the clip path (prefilled with
   `logs/cloned.wav`). The GUI maps these directly to `--voice-source` and
   `--clip`.

## The `--voice-source live` option: not a cloning path

`mitm.py --attack voice_clone` also accepts `--voice-source live` (its
default if `--voice-source` is omitted), together with `--mic-device-index`
to pick a PyAudio input device (`voice_clone/devices.py` lists them). In
this mode `mitm.py` just reads directly from that input device, live, the
same way `sender.py` reads a real microphone -- it does **no voice
conversion of its own**.

The intent behind this flag is to let a **separate, external real-time
voice-conversion tool** (for example w-okada's voice changer), routed
through a virtual audio cable, feed its converted output into that input
device, so the MITM would be relaying an already-converted voice live.
**That tool and the virtual-cable routing are not part of this project and
have not been set up or tested here.** Used as-is, `--voice-source live`
simply forwards whatever is plugged into the chosen input device --
ordinarily the attacker's own unmodified voice, not a cloned one. The
file-based path above is the implemented and tested voice-clone demo.

## Status and known limitations

- File-based voice-clone mode (`--voice-source file`) has been exercised
  across all three laptops: the receiver hears the substituted sentence in
  the sender's cloned voice.
- **Known limitation:** if the live call runs longer than the clip,
  `player.py` loops it from the start rather than stopping, so the same
  sentence repeats continuously for the rest of the call.
- `--voice-source live` is implemented as a plain input-device passthrough
  only; it performs no cloning by itself and depends on external tooling
  that isn't part of this project (see above).
- The MITM laptop does not need the TTS environment installed at all for
  the file-based path -- only the rendered WAV and the project's normal
  dependencies.

## Ethical note

Only clone a voice with that person's knowledge and consent -- in this
project, a teammate's voice, recorded specifically for this demo. This is
a controlled classroom demonstration of why voice alone is not a secure
way to verify who sent a message, not a tool for impersonating people
without consent.

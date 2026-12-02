"""
synthesize.py
==============
Extra Cryptoanalysis demo: "the MITM sends a message using the voice and
tone of the sender" (voice spoofing / impersonation), as asked by the
doctor.

IMPORTANT -- read this before you run it:
------------------------------------------
Real-time, live voice cloning (cloning a voice AS it is being spoken, with
no delay) is a research-grade problem and not realistic to build from
scratch for a course project. The approach used by essentially every
"voice cloning demo" you will find (including this one) is OFFLINE
few-shot cloning:

  1. BEFORE the live demo, take a short (~10-20 second) reference
     recording of the real sender's voice (logs/sender_original_weak.wav
     from an earlier run is perfect, or record a fresh clean sample).
  2. Run this script ONCE, offline, to synthesize a new sentence -- text
     the sender never actually said -- in that voice. This produces
     logs/cloned.wav.
  3. During the LIVE "active" MITM attack, instead of muting/adding noise
     to the real audio (see mitm.py tamper()), the MITM injects this
     pre-synthesized fake message instead. This is wired up for you in
     mitm.py's "--attack voice_clone --voice-source file" mode.

This still satisfies the requirement ("MITM can make it look like a
message was sent from the sender, in the sender's voice") -- it is simply
prepared moments before the demo rather than generated with zero latency
mid-sentence, which is true of nearly all publicly demonstrated voice
cloning systems.

Model used
----------
Coqui TTS's XTTS-v2 model (open source, Apache/non-commercial research
license depending on version -- check the license on your course's usage)
supports "voice cloning" from a single short reference clip, which is
exactly the few-shot scenario above.

One-time setup (on YOUR machine -- this needs Python 3.9-3.11, NOT the
same interpreter that might run the rest of this project if that is 3.12+):
    python -m venv tts_env
    source tts_env/bin/activate        # (Windows: tts_env\\Scripts\\activate)
    pip install TTS

If installing TTS is not possible on your machine/Python version, the
same idea works with other open-source voice-cloning toolkits (e.g.
Retrieval-based Voice Conversion, "RVC") -- the mitm.py integration below
only cares about the final WAV file, not which tool made it.

Usage:
    python voice_clone/synthesize.py \\
        --reference logs/sender_original_weak.wav \\
        --text "The password to the safe is one two three four." \\
        --output logs/cloned.wav

ETHICAL / ACADEMIC-INTEGRITY NOTE (put this in your report):
Only ever clone a voice with that person's knowledge and consent -- in
this project that means your own teammate's voice, recorded specifically
for this demo. Never use this script on a recording of someone who has
not agreed to it. This is a controlled classroom demonstration of why
voice authentication / voice alone is not a secure way to verify who sent
a message -- not a tool for impersonating real people without consent.
"""
from __future__ import annotations

import argparse
import os


def synthesize_with_coqui(reference_wav: str, text: str, output_wav: str, language: str = "en") -> None:
    """Clone the voice in `reference_wav` and speak `text` with it,
    saving the result to `output_wav`. Requires `pip install TTS`."""
    try:
        from TTS.api import TTS
    except ImportError as e:
        raise SystemExit(
            "Coqui TTS is not installed in this Python environment.\n"
            "Run:  pip install TTS   (needs Python 3.9-3.11)\n"
            "See the module docstring for a venv-based setup if your main "
            "project environment is on a newer Python version."
        ) from e

    import torch
    from TTS.tts.configs.xtts_config import XttsConfig
    from TTS.tts.models.xtts import XttsAudioConfig, XttsArgs
    from TTS.config.shared_configs import BaseDatasetConfig
    torch.serialization.add_safe_globals([XttsConfig, XttsAudioConfig, BaseDatasetConfig, XttsArgs])

    print(f"[*] Loading XTTS-v2 (first run downloads the model, ~1-2 GB) ...")
    tts = TTS("tts_models/multilingual/multi-dataset/xtts_v2")

    print(f"[*] Cloning the voice from '{reference_wav}' and synthesizing:")
    print(f"      \"{text}\"")
    tts.tts_to_file(
        text=text,
        speaker_wav=reference_wav,
        language=language,
        file_path=output_wav,
    )
    print(f"[+] Saved spoofed message to '{output_wav}'")
    print("[+] Next step: play this file alongside sender_original_weak.wav for a")
    print("    side-by-side comparison in your report/PPT, and/or wire it into")
    print("    mitm.py's '--attack voice_clone' mode for the live demo.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CS401 project - offline voice-cloning demo")
    parser.add_argument("--reference", required=True,
                         help="Path to a clean ~10-20s WAV recording of the real sender's voice "
                              "(e.g. logs/sender_original_weak.wav from an earlier demo run).")
    parser.add_argument("--text", required=True,
                         help="The NEW sentence to say in the sender's cloned voice "
                              "(something the sender never actually said).")
    parser.add_argument("--output", default="logs/cloned.wav",
                         help="Where to save the synthesized spoofed audio.")
    parser.add_argument("--language", default="en")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    synthesize_with_coqui(args.reference, args.text, args.output, args.language)

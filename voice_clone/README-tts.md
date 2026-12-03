# Making the voice-clone attack LIVE (real-time)

Your earlier note was right to push on this: true live voice conversion
needs a dedicated real-time model, not a script that renders one WAV file
offline and loops it. Here's the setup that makes it genuinely live, using
an existing, well-known open-source real-time voice changer instead of
trying to build real-time ML inference from scratch (which is a research
problem on its own, well beyond a course project).

## The idea

1. **Train/prime a voice model on the sender's voice, once, offline**
   (this part is unavoidably offline -- it's the "few-shot setup", like
   giving the system a sample of the voice to imitate; it is NOT the
   message content itself).
2. **During the live call**, the attacker (on Laptop B) talks normally
   into their own microphone. A real-time voice-conversion app running
   on Laptop B converts their voice into the sender's voice **as they
   speak**, with roughly 100-300ms of latency depending on your hardware.
3. The converted audio comes out of that app as a normal audio stream.
   You route it into a **virtual audio cable** so it looks, to any other
   program (including our `mitm.py`), like just another microphone.
4. `mitm.py --attack voice_clone` (already wired up for you) simply reads
   from that virtual "microphone" instead of a real one, encrypts each
   live chunk with the leaked key, and forwards it -- so the receiver
   hears the attacker's live words, in the sender's voice, in real time.

## Recommended tool: w-okada's real-time voice changer

Repo: https://github.com/w-okada/voice-changer (open source, runs locally,
no internet required after setup, widely used for exactly this live
voice-conversion use case).

1. Download/run it following its own README (it ships a one-click
   installer for Windows, and Docker/manual instructions for Mac/Linux).
2. In its web UI, upload a ~10-30 second clean reference clip of the
   sender's voice (e.g. `logs/sender_original_weak.wav` from an earlier
   run, or a fresh clean recording) and let it build the voice model.
3. Set its **audio input** to your physical microphone, and its
   **audio output** to a virtual audio cable (see below).
4. Start it. Talk into your mic -- you should hear the converted voice
   come out of the virtual cable in near-real-time.

## Virtual audio cable (makes the converter's output look like a microphone)

| OS | Tool | What it does |
|---|---|---|
| Windows | [VB-CABLE](https://vb-audio.com/Cable/) | Installs "CABLE Input"/"CABLE Output" devices |
| macOS | [BlackHole](https://github.com/ExistentialAudio/BlackHole) | Installs a virtual audio device |
| Linux | PulseAudio `module-null-sink` | `pactl load-module module-null-sink sink_name=voice_clone` then use its `.monitor` source as the input |

Set the voice changer's **output** device to the virtual cable's input
side, and that virtual cable's **output/monitor** becomes the input
device our `mitm.py` reads from.

## Wiring it into mitm.py

```bash
# 1. Find the virtual cable's PyAudio device index:
python voice_clone/devices.py

# 2. Run the MITM pointed at that device index (replace 3 with your result):
python mitm.py --attack voice_clone --mic-device-index 3
```

That's it -- no code changes needed on your end beyond picking the right
device index. Everything else (AES re-encryption, HMAC re-signing, the
socket relay) is identical to the existing Run 2 active-attack pipeline.

## If you're short on time before the deadline

Setting up a real-time voice changer + virtual cable on three different
laptops the week before project discussion is a real time cost. If you
run out of time, fall back to the simpler, already-working option:

```bash
python voice_clone/synthesize.py \
    --reference logs/sender_original_weak.wav \
    --text "..." --output logs/cloned.wav
python mitm.py --attack voice_clone --voice-source file
```

**Be upfront about this trade-off in your report**: say explicitly which
one you ran for the live demo, and if it's the file-based fallback,
explain in one paragraph how the live version *would* work (the above
steps) and why you chose the simpler option given the time constraint.
Graders generally respond well to an honest, well-reasoned trade-off
explanation -- much better than quietly hoping no one asks.

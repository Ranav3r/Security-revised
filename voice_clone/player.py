"""
player.py
=========
Small helper used by mitm.py's "--attack voice_clone" mode. Loads the
clip produced by synthesize.py and
hands it out in the SAME chunk size/format as the live microphone
(see common/audio_io.py: CHANNELS=1, RATE=16000, 16-bit PCM, CHUNK=2048
samples), so it can be substituted chunk-for-chunk into the normal
encrypt -> HMAC -> forward pipeline exactly like tamper() does for
mute/reverse/noise.

If the spoofed message is shorter than the live conversation, it loops;
if it is longer, it is simply truncated to however many chunks the real
call lasted.
"""
from __future__ import annotations

import wave

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import audio_io  # noqa: E402


class ClipPlayer:
    """Reads a WAV file and yields it back in audio_io-sized raw PCM
    chunks, resampling the channel/sample-width if needed so it matches
    what the rest of the pipeline (AES/HMAC/socket code) expects."""

    def __init__(self, wav_path: str):
        self._wav = wave.open(wav_path, "rb")
        if self._wav.getframerate() != audio_io.RATE or self._wav.getnchannels() != audio_io.CHANNELS:
            raise ValueError(
                f"'{wav_path}' is {self._wav.getframerate()} Hz / "
                f"{self._wav.getnchannels()}-channel, but this project's audio pipeline "
                f"uses {audio_io.RATE} Hz / {audio_io.CHANNELS}-channel. "
                f"Convert it first, e.g.:\n"
                f"  ffmpeg -i {wav_path} -ar {audio_io.RATE} -ac {audio_io.CHANNELS} "
                f"-sample_fmt s16 {wav_path}.converted.wav"
            )
        self._frames_total = self._wav.getnframes()
        self._pos = 0

    def next_chunk(self) -> bytes:
        """Return exactly one audio_io.CHUNK-sized raw PCM chunk, looping
        back to the start of the file if it runs out."""
        remaining = self._frames_total - self._pos
        if remaining <= 0:
            self._wav.rewind()
            self._pos = 0
        data = self._wav.readframes(audio_io.CHUNK)
        self._pos += audio_io.CHUNK
        if len(data) < audio_io.RAW_CHUNK_BYTES:
            # Pad the final partial chunk with silence so sizes stay exact.
            data = data + b"\x00" * (audio_io.RAW_CHUNK_BYTES - len(data))
        return data

    def close(self):
        self._wav.close()

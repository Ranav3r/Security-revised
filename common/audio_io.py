"""
audio_io.py
===========
Thin wrapper around PyAudio for real-time microphone capture and speaker
playback. Kept separate from the crypto and networking code so that each
part of the project can be tested/graded independently (this also matches
good software-engineering practice, which the "S/W Implementation" rubric
item rewards).

Install on each of the 3 laptops BEFORE running anything:
    pip install pyaudio cryptography

(Windows users: if `pip install pyaudio` fails, install the prebuilt
wheel instead: `pip install pipwin && pipwin install pyaudio`)
"""

from __future__ import annotations

try:
    import pyaudio
except ImportError as e:  # pragma: no cover
    raise SystemExit(
        "PyAudio is not installed on this machine.\n"
        "Install it first:  pip install pyaudio\n"
        "(Windows: pip install pipwin ; pipwin install pyaudio)\n"
    ) from e

# ---- Audio format used by ALL three programs (must match exactly) --------
FORMAT = pyaudio.paInt16   # 16-bit samples
CHANNELS = 1               # mono (smaller, simpler, good enough for voice)
RATE = 16000               # 16 kHz sample rate (good for speech, low bandwidth)
CHUNK = 2048               # samples per chunk read from the microphone
# At RATE=16000, CHANNELS=1, 16-bit: 1 chunk = 2048 * 2 bytes = 4096 bytes
# of raw audio, i.e. 1 chunk = 2048/16000 = 0.128 seconds of audio.
RAW_CHUNK_BYTES = CHUNK * CHANNELS * 2  # 2 bytes per 16-bit sample


def list_input_devices() -> list[dict]:
    """Return every available audio INPUT device with its PyAudio index,
    name, and max input channels. Used by voice_clone/devices.py so you can
    find the index of a virtual-cable device (e.g. "CABLE Output",
    "BlackHole 2ch", a PulseAudio monitor) for the live voice-clone demo."""
    pa = pyaudio.PyAudio()
    devices = []
    for i in range(pa.get_device_count()):
        info = pa.get_device_info_by_index(i)
        if info.get("maxInputChannels", 0) > 0:
            devices.append({
                "index": i,
                "name": info.get("name"),
                "max_input_channels": info.get("maxInputChannels"),
                "default_sample_rate": info.get("defaultSampleRate"),
            })
    pa.terminate()
    return devices


class MicrophoneStream:
    """Open a microphone (or any INPUT device, e.g. a virtual audio cable)
    and yield raw PCM chunks. Pass device_index to pick a specific device
    instead of the system default -- see voice_clone/devices.py."""

    def __init__(self, device_index: int | None = None):
        self._pa = pyaudio.PyAudio()
        self._stream = self._pa.open(
            format=FORMAT, channels=CHANNELS, rate=RATE,
            input=True, input_device_index=device_index,
            frames_per_buffer=CHUNK,
        )

    def read_chunk(self) -> bytes:
        return self._stream.read(CHUNK, exception_on_overflow=False)

    def close(self):
        self._stream.stop_stream()
        self._stream.close()
        self._pa.terminate()


class SpeakerStream:
    """Open the default speaker/headphones and play raw PCM chunks."""

    def __init__(self):
        self._pa = pyaudio.PyAudio()
        self._stream = self._pa.open(
            format=FORMAT,
            channels=CHANNELS,
            rate=RATE,
            output=True,
            frames_per_buffer=CHUNK,
        )

    def play_chunk(self, data: bytes) -> None:
        self._stream.write(data, exception_on_underflow=False)

    def close(self):
        self._stream.stop_stream()
        self._stream.close()
        self._pa.terminate()


class WaveFileWriter:
    """
    Also save everything that is played/received to a .wav file.
    This gives you concrete evidence (actual audio files) for the
    "Test and Results" section of the report/PPT: e.g. you can open
    run2_received_tampered.wav in Audacity and SHOW the waveform
    distortion caused by the active MITM attack.
    """

    def __init__(self, path: str):
        import wave
        self._wave = wave.open(path, "wb")
        self._wave.setnchannels(CHANNELS)
        self._wave.setsampwidth(2)  # 16-bit = 2 bytes
        self._wave.setframerate(RATE)

    def write_chunk(self, data: bytes) -> None:
        self._wave.writeframes(data)

    def close(self):
        self._wave.close()

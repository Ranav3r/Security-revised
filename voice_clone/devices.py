"""
devices.py
==========
Run this on the MITM laptop to find the PyAudio device index of your
virtual audio cable (see voice_clone/README.md), which you then
pass to mitm.py as --mic-device-index.

Usage:
    python voice_clone/devices.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import audio_io  # noqa: E402

if __name__ == "__main__":
    devices = audio_io.list_input_devices()
    print(f"{'Index':<6} {'Max In Ch':<10} {'Sample Rate':<12} Name")
    print("-" * 70)
    for d in devices:
        print(f"{d['index']:<6} {d['max_input_channels']:<10} "
              f"{d['default_sample_rate']:<12} {d['name']}")
    print("\nLook for your virtual-cable device here (e.g. 'CABLE Output', "
          "'BlackHole 2ch', or a PulseAudio *.monitor source) and pass its "
          "Index to mitm.py with --mic-device-index.")

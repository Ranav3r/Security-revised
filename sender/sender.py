"""
sender.py  --  User A (the SENDER)
===================================
Run on Laptop A.

Captures live audio from the microphone, encrypts every chunk, and streams
it over TCP. The sender ALWAYS connects to the MITM relay's address (see
common/config.py) -- in this simplified 3-laptop classroom setup, the
"man in the middle" position is created by literally routing the traffic
through User C's laptop at the application layer (rather than a stealth
ARP-spoofing attack), exactly as drawn in the course's network diagrams.

Usage:
    python sender/sender.py --mode weak      # Run 1 and Run 2 (static key)
        python sender/sender.py --mode secure --receiver-fingerprint "<64 hex chars>"   # Run 3

Press Ctrl+C to stop.
"""
import argparse
import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import audio_io  # noqa: E402
import crypto_utils as crypto  # noqa: E402
import config  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import network_discovery  # noqa: E402

def run(mode: str, target_ip: str, target_port: int, receiver_fingerprint: str | None = None) -> None:
    print(f"[SENDER] Mode = {mode.upper()}")

    # ---- Secure mode: authenticate the receiver's public key BEFORE connecting ----
    receiver_public_key = None
    if mode == "secure":
        public_key_path = os.path.join(os.path.dirname(__file__), "..", config.RECEIVER_PUBLIC_KEY_PATH)
        print(f"[SENDER] Loading receiver's RSA PUBLIC key from {public_key_path}")
        receiver_public_key = crypto.rsa_load_public_key(public_key_path)
        try:
            crypto.check_receiver_fingerprint(receiver_public_key, receiver_fingerprint)
        except ValueError as e:
            raise SystemExit(f"[SENDER] ERROR: {e}") from e
        print("[SENDER] Receiver public key fingerprint verified.")

    print(f"[SENDER] Connecting to {target_ip}:{target_port} ...")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((target_ip, target_port))
    print("[SENDER] Connected.")

    # ---- Step 1: establish the AES session key -------------------------
    if mode == "weak":
        aes_key = config.STATIC_DEMO_KEY
        print("[SENDER] Using STATIC pre-shared key (Run 1 / Run 2 - insecure by design).")
        # No handshake needed: everyone (including the attacker) already
        # "knows" this key, exactly like a careless real deployment.
        sock.sendall(b"WEAK")  # 4-byte mode flag so the other side knows what to expect

    elif mode == "secure":
        print("[SENDER] Generating a fresh random AES-256 session key ...")
        aes_key = crypto.generate_aes_key()
        wrapped_key = crypto.rsa_wrap_key(receiver_public_key, aes_key)
        print(f"[SENDER] Session key wrapped with RSA-OAEP ({len(wrapped_key)} bytes). Sending ...")
        sock.sendall(b"SECR")
        sock.sendall(len(wrapped_key).to_bytes(4, "big"))
        sock.sendall(wrapped_key)
        print("[SENDER] NOTE: anyone on the wire (including the MITM) sees only the")
        print("[SENDER] wrapped key, which is useless without the receiver's RSA")
        print("[SENDER] PRIVATE key -- this is what defeats Run 3's eavesdropper.")
    else:
        raise ValueError("mode must be 'weak' or 'secure'")

    # ---- Step 2: stream the microphone, encrypted -----------------------
    mic = audio_io.MicrophoneStream()
    writer = audio_io.WaveFileWriter(f"logs/sender_original_{mode}.wav")
    print("[SENDER] Streaming microphone audio. Press Ctrl+C to stop.")

    chunk_count = 0
    try:
        while True:
            raw_chunk = mic.read_chunk()
            writer.write_chunk(raw_chunk)  # keep an unencrypted copy for comparison later

            seq = chunk_count + 1  # per-session sequence number, starts at 1
            nonce, ciphertext = crypto.aes_encrypt(aes_key, raw_chunk)
            tag = crypto.packet_tag(aes_key, seq, nonce, ciphertext)
            packet = crypto.pack_packet(seq, nonce, tag, ciphertext)
            sock.sendall(packet)

            chunk_count += 1
            if chunk_count % 50 == 0:
                seconds = chunk_count * audio_io.CHUNK / audio_io.RATE
                print(f"[SENDER] Sent {chunk_count} chunks (~{seconds:.1f}s of audio)")
    except KeyboardInterrupt:
        print("\n[SENDER] Stopping (Ctrl+C) ...")
    finally:
        mic.close()
        writer.close()
        sock.close()
        print("[SENDER] Closed cleanly.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CS401 project - audio sender")
    parser.add_argument("--mode", choices=["weak", "secure"], default="weak",
                         help="weak = static shared key (Run 1/2); secure = RSA-exchanged key (Run 3)")
    parser.add_argument("--target-ip", default=config.MITM_IP,
                         help="IP of the NEXT hop on the wire. In the 3-laptop setup this is "
                              "the MITM's IP for Run 1/2/3 (User C sits in the middle every time); "
                              "use the receiver's own IP only for a direct 1-to-1 sanity test "
                              "with no attacker present.")
    parser.add_argument("--target-port", type=int, default=config.PORT_SENDER_TO_MITM)
    parser.add_argument("--receiver-fingerprint", default=None,
                         help="REQUIRED in secure mode: SHA-256 fingerprint of the receiver's RSA "
                              "public key (64 hex chars, colons optional), printed by the receiver "
                              "at startup. Compare it over a channel the MITM cannot alter.")
    parser.add_argument("--auto-discover", action="store_true",
                         help="Scan the local subnet for a host listening on --target-port "
                              "instead of requiring --target-ip. Errors out cleanly if zero "
                              "or multiple hosts are found.")
    parser.add_argument("--subnet", default=None,
                         help="CIDR subnet to scan when --auto-discover is used, e.g. "
                              "192.168.100.0/24. Omit to auto-detect this machine's own /24.")
    args = parser.parse_args()

    if args.auto_discover:
        subnet = args.subnet or network_discovery.get_local_subnet()
        try:
            candidates = network_discovery.scan_subnet(subnet, args.target_port)
        except ValueError as e:
            raise SystemExit(f"[SENDER] ERROR: invalid subnet '{subnet}': {e}")
        if not candidates:
            raise SystemExit(f"[SENDER] ERROR: no host found listening on port "
                              f"{args.target_port} in {subnet}. Use --target-ip instead.")
        if len(candidates) > 1:
            raise SystemExit(f"[SENDER] ERROR: multiple hosts found on port "
                              f"{args.target_port}: {', '.join(candidates)}. "
                              f"Re-run with --target-ip set explicitly.")
        target_ip = candidates[0]
        print(f"[SENDER] Auto-discovered target at {target_ip}:{args.target_port}")
    else:
        target_ip = args.target_ip

    os.makedirs("logs", exist_ok=True)
    run(args.mode, target_ip, args.target_port, args.receiver_fingerprint)

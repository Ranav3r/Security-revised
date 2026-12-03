"""
receiver.py  --  User B (the RECEIVER / "guest")
===================================================
Run on Laptop C (the real destination).

Listens for an incoming connection (which, in the 3-laptop demo, actually
comes from the MITM relay, not directly from the sender -- see mitm.py),
establishes the AES session key the same way the sender did, then
receives, verifies, decrypts and PLAYS every audio chunk in real time.

Usage:
    python receiver/receiver.py --mode weak      # Run 1 and Run 2
    python receiver/receiver.py --mode secure    # Run 3

Press Ctrl+C to stop.
"""
import argparse
import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import audio_io  # noqa: E402
import crypto_utils as crypto  # noqa: E402
import config  # noqa: E402


def run(mode: str, listen_port: int) -> None:
    private_key = None
    if mode == "secure":
        # Load at startup so the fingerprint can be shown BEFORE any sender connects.
        private_key_path = os.path.join(os.path.dirname(__file__), "..", config.RECEIVER_PRIVATE_KEY_PATH)
        print(f"[RECEIVER] Loading MY RSA PRIVATE key from {private_key_path}")
        private_key = crypto.rsa_load_private_key(private_key_path)
        print("[RECEIVER] My RSA public key fingerprint (SHA-256):")
        print(f"[RECEIVER]   {crypto.public_key_fingerprint(private_key.public_key())}")
        print("[RECEIVER] Give this to the sender as --receiver-fingerprint.")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", listen_port))
    listener.listen(1)
    listener.settimeout(1.0)
    print(f"[RECEIVER] Mode = {mode.upper()}")
    print(f"[RECEIVER] Waiting for a connection on port {listen_port} ...")
    conn = None
    addr = None
    mode_flag = None
    while True:
        try:
            candidate_conn, candidate_addr = listener.accept()
        except TimeoutError:
            continue
        # Ignore discovery/port-scan probes that connect and send nothing.
        try:
            candidate_conn.settimeout(5.0)
            mode_flag = crypto.recv_exact(candidate_conn, 4)
            candidate_conn.settimeout(None)
        except (ConnectionError, TimeoutError) as e:
            print(f"[RECEIVER] Ignoring connection from {candidate_addr} that sent no "
                  f"data (likely a port probe/scan): {e}")
            candidate_conn.close()
            continue
        conn, addr = candidate_conn, candidate_addr
        break

    print(f"[RECEIVER] Connected from {addr}")

        # ---- Step 1: establish the AES session key --------------------------
    try:
        if mode_flag == b"WEAK":
            if mode != "weak":
                raise crypto.ProtocolError(
                    "mode mismatch: sender used WEAK but this receiver is --mode secure")
            aes_key = config.STATIC_DEMO_KEY
            print("[RECEIVER] Using STATIC pre-shared key (Run 1 / Run 2).")
        elif mode_flag == b"SECR":
            if mode != "secure":
                raise crypto.ProtocolError(
                    "mode mismatch: sender used SECURE but this receiver is --mode weak")
            wrapped_key = crypto.recv_wrapped_key(conn, private_key.key_size // 8)
            aes_key = crypto.unwrap_session_key(private_key, wrapped_key)
            print("[RECEIVER] Unwrapped the AES session key with my RSA private key.")
        else:
            raise crypto.ProtocolError(f"Unknown mode flag: {mode_flag!r}")
    except ConnectionError as e:   # includes ProtocolError and "socket closed early"
        print(f"[RECEIVER] Handshake failed ({type(e).__name__}: {e}). Closing connection.")
        conn.close()
        listener.close()
        return

    # ---- Step 2: receive, verify, decrypt, play -------------------------
    speaker = audio_io.SpeakerStream()
    writer = audio_io.WaveFileWriter(f"logs/receiver_output_{mode}.wav")
    print("[RECEIVER] Playing incoming audio. Press Ctrl+C to stop.")

    packet_count = 0
    rejected_count = 0   # bad HMAC tag
    dropped_count = 0    # valid tag, but duplicate / out-of-order seq
    missing_count = 0    # packets skipped by gaps in seq
    last_accepted = 0    # sender starts at 1
    try:
        while True:
            body = crypto.recv_packet(conn)
            seq, nonce, tag, ciphertext = crypto.unpack_packet(body)

            decision = crypto.check_packet(aes_key, seq, nonce, ciphertext, tag, last_accepted)

            if decision.status == crypto.PACKET_BAD_HMAC:
                # Bad tag: do NOT touch sequence state.
                rejected_count += 1
                print(f"[RECEIVER] !! INTEGRITY CHECK FAILED on packet {packet_count} "
                      f"(claimed seq {seq}) -- chunk was modified in transit. Rejecting it "
                      f"(playing silence instead of corrupted audio).")
                plain = b"\x00" * (len(ciphertext))
            elif decision.status == crypto.PACKET_DROPPED:
                # Authentic but duplicate or out-of-order: drop silently, no state change.
                dropped_count += 1
                print(f"[RECEIVER] !! Dropped seq {seq} (last accepted {last_accepted}): "
                      f"duplicate or out-of-order packet.")
                continue
            else:
                if decision.missing:
                    missing_count += decision.missing
                    print(f"[RECEIVER] Gap: {decision.missing} packet(s) missing before seq {seq}.")
                last_accepted = seq   # updated only AFTER the tag verified
                plain = crypto.aes_decrypt(aes_key, nonce, ciphertext)

            speaker.play_chunk(plain)
            writer.write_chunk(plain)

            packet_count += 1
            if packet_count % 50 == 0:
                seconds = packet_count * audio_io.CHUNK / audio_io.RATE
                print(f"[RECEIVER] Received {packet_count} chunks (~{seconds:.1f}s), "
                      f"{rejected_count} rejected, {dropped_count} dropped so far")
    except (KeyboardInterrupt, ConnectionError) as e:
        print(f"\n[RECEIVER] Stopping ({type(e).__name__}: {e}) ...")
    finally:
        speaker.close()
        writer.close()
        conn.close()
        listener.close()
        print(f"[RECEIVER] Closed cleanly. Total packets: {packet_count}, "
              f"rejected (tampered): {rejected_count}, dropped (replay/reorder): {dropped_count}, "
              f"missing (gaps): {missing_count}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CS401 project - audio receiver")
    parser.add_argument("--mode", choices=["weak", "secure"], default="weak")
    parser.add_argument("--listen-port", type=int, default=config.PORT_MITM_TO_RECEIVER)
    args = parser.parse_args()

    os.makedirs("logs", exist_ok=True)
    run(args.mode, args.listen_port)

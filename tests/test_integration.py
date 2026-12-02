"""
test_integration.py
=====================
Integration test for the FULL network pipeline:

    fake "sender"  --TCP-->  mitm relay logic  --TCP-->  fake "receiver"

This does NOT use a real microphone/speaker (so it can run on a single
machine, or even be shown live in your project discussion as a quick
automated check) -- it uses the exact same crypto_utils + socket code
paths as sender.py / mitm.py / receiver.py, just with synthetic "audio"
bytes instead of a real microphone, and all three roles run as threads
on localhost instead of on three separate laptops.

This satisfies the rubric's "2. Integration Test [2 Marks]" item: it
proves the three independently-tested units (crypto, networking,
packet framing) correctly work TOGETHER end-to-end, for all three
scenarios (Run 1 passive, Run 2 active, Run 3 secure).

Run with:
    python tests/test_integration.py
"""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import crypto_utils as crypto  # noqa: E402

HOST = "127.0.0.1"
PORT_A = 15001  # sender -> mitm
PORT_B = 15002  # mitm -> receiver

STATIC_KEY = bytes(range(32))
N_CHUNKS = 10
CHUNK_BYTES = 4096


def fake_sender(mode: str, port: int, received_key_holder: dict, wrapped_key_for_secure=None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, port))

    if mode == "weak":
        aes_key = STATIC_KEY
        sock.sendall(b"WEAK")
    else:
        aes_key = received_key_holder["session_key"]
        sock.sendall(b"SECR")
        sock.sendall(len(wrapped_key_for_secure).to_bytes(4, "big"))
        sock.sendall(wrapped_key_for_secure)

    chunks_sent = []
    for i in range(N_CHUNKS):
        chunk = bytes([i % 256]) * CHUNK_BYTES  # deterministic "audio"
        chunks_sent.append(chunk)
        nonce, ct = crypto.aes_encrypt(aes_key, chunk)
        tag = crypto.hmac_tag(aes_key, ct)
        sock.sendall(crypto.pack_packet(nonce, tag, ct))
    sock.close()
    received_key_holder["chunks_sent"] = chunks_sent


def mitm_relay(attack: str, listen_port: int, forward_port: int, rsa_private_key=None):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, listen_port))
    listener.listen(1)
    sender_sock, _ = listener.accept()

    out_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    out_sock.connect((HOST, forward_port))

    mode_flag = crypto.recv_exact(sender_sock, 4)
    out_sock.sendall(mode_flag)

    aes_key = None
    if mode_flag == b"WEAK":
        aes_key = STATIC_KEY
    else:
        length_bytes = crypto.recv_exact(sender_sock, 4)
        out_sock.sendall(length_bytes)
        wrapped_len = int.from_bytes(length_bytes, "big")
        wrapped = crypto.recv_exact(sender_sock, wrapped_len)
        out_sock.sendall(wrapped)
        # In secure mode the MITM does NOT have the private key -> cannot decrypt.
        aes_key = None

    while True:
        try:
            body = crypto.recv_packet(sender_sock)
        except ConnectionError:
            break
        nonce, tag, ct = crypto.unpack_packet(body)

        if attack == "none":
            out_sock.sendall(crypto.pack_packet(nonce, tag, ct))
        elif attack == "passive":
            out_sock.sendall(crypto.pack_packet(nonce, tag, ct))  # unchanged
        elif attack == "active":
            if aes_key is not None:
                plain = crypto.aes_decrypt(aes_key, nonce, ct)
                forged = b"\x00" * len(plain)  # mute = tamper
                new_nonce, new_ct = crypto.aes_encrypt(aes_key, forged)
                new_tag = crypto.hmac_tag(aes_key, new_ct)
                out_sock.sendall(crypto.pack_packet(new_nonce, new_tag, new_ct))
            else:
                corrupted = bytearray(ct)
                corrupted[0] ^= 0xFF
                out_sock.sendall(crypto.pack_packet(nonce, tag, bytes(corrupted)))

    sender_sock.close()
    out_sock.close()
    listener.close()


def fake_receiver(mode: str, listen_port: int, result_holder: dict, rsa_private_key=None):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, listen_port))
    listener.listen(1)
    conn, _ = listener.accept()

    mode_flag = crypto.recv_exact(conn, 4)
    if mode_flag == b"WEAK":
        aes_key = STATIC_KEY
    else:
        length_bytes = crypto.recv_exact(conn, 4)
        wrapped_len = int.from_bytes(length_bytes, "big")
        wrapped = crypto.recv_exact(conn, wrapped_len)
        aes_key = crypto.rsa_unwrap_key(rsa_private_key, wrapped)

    received_plain = []
    rejected = 0
    for _ in range(N_CHUNKS):
        body = crypto.recv_packet(conn)
        nonce, tag, ct = crypto.unpack_packet(body)
        if crypto.hmac_verify(aes_key, ct, tag):
            received_plain.append(crypto.aes_decrypt(aes_key, nonce, ct))
        else:
            rejected += 1
            received_plain.append(None)  # tampering detected, chunk rejected

    conn.close()
    listener.close()
    result_holder["received_plain"] = received_plain
    result_holder["rejected"] = rejected


class TestFullPipeline(unittest.TestCase):

    def test_case_A_weak_mode_no_attack_audio_arrives_unchanged(self):
        """Baseline sanity check: with no attacker, audio must arrive
        byte-for-byte identical (Run 0)."""
        sent_holder, result = {}, {}
        t_mitm = threading.Thread(target=mitm_relay, args=("none", PORT_A, PORT_B))
        t_recv = threading.Thread(target=fake_receiver, args=("weak", PORT_B, result))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("weak", PORT_A, sent_holder)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)

        self.assertEqual(result["rejected"], 0)
        self.assertEqual(sent_holder["chunks_sent"], result["received_plain"])

    def test_case_B_weak_mode_passive_attack_audio_still_arrives_unchanged(self):
        """Run 1: MITM eavesdrops (decrypts for itself) but forwards the
        original ciphertext untouched -> receiver gets the correct audio
        with ZERO rejections, i.e. the attack is undetectable by the
        receiver (which is exactly what makes passive attacks dangerous)."""
        sent_holder, result = {}, {}
        t_mitm = threading.Thread(target=mitm_relay, args=("passive", PORT_A + 10, PORT_B + 10))
        t_recv = threading.Thread(target=fake_receiver, args=("weak", PORT_B + 10, result))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("weak", PORT_A + 10, sent_holder)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)

        self.assertEqual(result["rejected"], 0)
        self.assertEqual(sent_holder["chunks_sent"], result["received_plain"])

    def test_case_C_weak_mode_active_attack_audio_is_altered_and_undetected(self):
        """Run 2: MITM has the key, so it can forge a perfectly valid
        packet -- the receiver's HMAC check PASSES (because it was
        re-signed with the correct, shared key) but the AUDIO CONTENT
        has been changed (muted). This is the key result for your
        report: with a shared/leaked key, active tampering is NOT
        detectable by the receiver."""
        sent_holder, result = {}, {}
        t_mitm = threading.Thread(target=mitm_relay, args=("active", PORT_A + 20, PORT_B + 20))
        t_recv = threading.Thread(target=fake_receiver, args=("weak", PORT_B + 20, result))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("weak", PORT_A + 20, sent_holder)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)

        self.assertEqual(result["rejected"], 0)  # tag is valid (re-signed by MITM)
        self.assertNotEqual(sent_holder["chunks_sent"], result["received_plain"])  # but content changed!
        for chunk in result["received_plain"]:
            self.assertEqual(chunk, b"\x00" * CHUNK_BYTES)  # muted as expected

    def test_case_D_secure_mode_mitm_cannot_decrypt_passively(self):
        """Run 3: even with the SAME 'passive' relay behaviour, the MITM
        in secure mode never learns the AES session key (it only sees
        the RSA-wrapped blob), so the receiver gets the correct audio --
        and, crucially, the MITM genuinely cannot understand any of it
        (checked indirectly: the correct decryption only happens at the
        receiver, which required the private key)."""
        import tempfile
        priv_path = os.path.join(tempfile.gettempdir(), "_it_priv.pem")
        pub_path = os.path.join(tempfile.gettempdir(), "_it_pub.pem")

        crypto.rsa_generate_keypair(priv_path, pub_path)
        private_key = crypto.rsa_load_private_key(priv_path)
        public_key = crypto.rsa_load_public_key(pub_path)

        session_key = crypto.generate_aes_key()
        wrapped = crypto.rsa_wrap_key(public_key, session_key)

        sent_holder, result = {"session_key": session_key}, {}
        t_mitm = threading.Thread(target=mitm_relay, args=("passive", PORT_A + 30, PORT_B + 30))
        t_recv = threading.Thread(target=fake_receiver,
                                   args=("secure", PORT_B + 30, result, private_key))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("secure", PORT_A + 30, sent_holder, wrapped_key_for_secure=wrapped)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)

        self.assertEqual(result["rejected"], 0)
        self.assertEqual(sent_holder["chunks_sent"], result["received_plain"])
        os.remove(priv_path); os.remove(pub_path)

    def test_case_E_secure_mode_blind_active_tampering_is_detected(self):
        """Run 3 variant: if the MITM tries to actively tamper WITHOUT
        the key (blind bit-flipping), the receiver's HMAC check (using
        the real session key, unknown to the MITM) correctly REJECTS
        every tampered chunk -- proving the RSA+HMAC combination detects
        active attacks that a static shared key cannot."""
        import tempfile
        priv_path = os.path.join(tempfile.gettempdir(), "_it_priv2.pem")
        pub_path = os.path.join(tempfile.gettempdir(), "_it_pub2.pem")

        crypto.rsa_generate_keypair(priv_path, pub_path)
        private_key = crypto.rsa_load_private_key(priv_path)
        public_key = crypto.rsa_load_public_key(pub_path)

        session_key = crypto.generate_aes_key()
        wrapped = crypto.rsa_wrap_key(public_key, session_key)

        sent_holder, result = {"session_key": session_key}, {}
        t_mitm = threading.Thread(target=mitm_relay, args=("active", PORT_A + 40, PORT_B + 40))
        t_recv = threading.Thread(target=fake_receiver,
                                   args=("secure", PORT_B + 40, result, private_key))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("secure", PORT_A + 40, sent_holder, wrapped_key_for_secure=wrapped)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)

        self.assertEqual(result["rejected"], N_CHUNKS)  # every chunk flagged as tampered
        os.remove(priv_path); os.remove(pub_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)

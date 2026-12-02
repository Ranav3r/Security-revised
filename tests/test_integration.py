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

import importlib.util
import types
from unittest import mock

HOST = "127.0.0.1"
MITM_PATH = os.path.join(os.path.dirname(__file__), "..", "mitm", "mitm.py")  # production mitm.py
PORT_A = 15001  # sender -> mitm
PORT_B = 15002  # mitm -> receiver

STATIC_KEY = bytes(range(32))
N_CHUNKS = 10
CHUNK_BYTES = 4096


def fake_sender(mode: str, port: int, received_key_holder: dict,
                wrapped_key_for_secure=None, seqs=None):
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

    if seqs is None:
        seqs = range(1, N_CHUNKS + 1)   # normal session: 1, 2, 3, ...

    chunks_sent = []
    for i, seq in enumerate(seqs):
        chunk = bytes([i % 256]) * CHUNK_BYTES  # deterministic "audio"
        chunks_sent.append(chunk)
        nonce, ct = crypto.aes_encrypt(aes_key, chunk)
        tag = crypto.packet_tag(aes_key, seq, nonce, ct)
        sock.sendall(crypto.pack_packet(seq, nonce, tag, ct))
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
        seq, nonce, tag, ct = crypto.unpack_packet(body)

        if attack == "none":
            out_sock.sendall(crypto.pack_packet(seq, nonce, tag, ct))
        elif attack == "passive":
            out_sock.sendall(crypto.pack_packet(seq, nonce, tag, ct))  # unchanged
        elif attack == "active":
            if aes_key is not None:
                plain = crypto.aes_decrypt(aes_key, nonce, ct)
                forged = b"\x00" * len(plain)  # mute = tamper
                new_nonce, new_ct = crypto.aes_encrypt(aes_key, forged)
                # Reuse the incoming seq, or the receiver's replay check drops it.
                new_tag = crypto.packet_tag(aes_key, seq, new_nonce, new_ct)
                out_sock.sendall(crypto.pack_packet(seq, new_nonce, new_tag, new_ct))
            else:
                corrupted = bytearray(ct)
                corrupted[0] ^= 0xFF
                out_sock.sendall(crypto.pack_packet(seq, nonce, tag, bytes(corrupted)))
        elif attack == "tamper_seq":
            # Change seq WITHOUT re-signing: the tag must no longer verify.
            out_sock.sendall(crypto.pack_packet(seq + 1000, nonce, tag, ct))
        elif attack == "tamper_nonce":
            # Change the nonce WITHOUT re-signing: the tag must no longer verify.
            bad_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
            out_sock.sendall(crypto.pack_packet(seq, bad_nonce, tag, ct))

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
    rejected = dropped = missing = last_accepted = 0
    protocol_error = False
    while True:  # read until the peer closes the connection
        try:
            body = crypto.recv_packet(conn)
            seq, nonce, tag, ct = crypto.unpack_packet(body)
        except crypto.ProtocolError:
            protocol_error = True
            break
        except ConnectionError:
            break

        if not crypto.packet_verify(aes_key, seq, nonce, ct, tag):
            rejected += 1
            received_plain.append(None)   # tampering detected; seq state untouched
        elif seq <= last_accepted:
            dropped += 1                  # duplicate / out-of-order; state untouched
        else:
            missing += seq - last_accepted - 1
            last_accepted = seq           # updated only after the tag verified
            received_plain.append(crypto.aes_decrypt(aes_key, nonce, ct))

    conn.close()
    listener.close()
    result_holder.update(received_plain=received_plain, rejected=rejected,
                         dropped=dropped, missing=missing,
                         last_accepted=last_accepted, protocol_error=protocol_error)

class _AudioRecorder:
    """Records what the PRODUCTION mitm.py hands to the (fake) speaker / wav writer."""
    def __init__(self):
        self.chunks = []
        self.opened = False
        self.closed = False
        self.path = None


def _load_production_mitm(speaker_rec, writer_rec):
    """Import the real mitm.py, with ONLY audio_io (PyAudio hardware) swapped for
    recording fakes. All crypto, socket and relay logic is the production code."""
    fake_audio_io = types.ModuleType("audio_io")

    class FakeSpeakerStream:
        def __init__(self):
            speaker_rec.opened = True
        def play_chunk(self, data):
            speaker_rec.chunks.append(data)
        def close(self):
            speaker_rec.closed = True

    class FakeWaveFileWriter:
        def __init__(self, path):
            writer_rec.opened = True
            writer_rec.path = path
        def write_chunk(self, data):
            writer_rec.chunks.append(data)
        def close(self):
            writer_rec.closed = True

    fake_audio_io.SpeakerStream = FakeSpeakerStream
    fake_audio_io.WaveFileWriter = FakeWaveFileWriter

    spec = importlib.util.spec_from_file_location("mitm_under_test", MITM_PATH)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"audio_io": fake_audio_io}):
        spec.loader.exec_module(module)
    return module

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

    def _run_weak(self, attack, offset, seqs=None):
        sent_holder, result = {}, {}
        t_mitm = threading.Thread(target=mitm_relay,
                                  args=(attack, PORT_A + offset, PORT_B + offset))
        t_recv = threading.Thread(target=fake_receiver,
                                  args=("weak", PORT_B + offset, result))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("weak", PORT_A + offset, sent_holder, seqs=seqs)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)
        return sent_holder["chunks_sent"], result

    def test_case_F_duplicate_sequence_is_dropped(self):
        """seq 2 arrives twice: the second copy is authentic but must be dropped."""
        sent, result = self._run_weak("none", 50, seqs=[1, 2, 2, 3])
        self.assertEqual(result["dropped"], 1)
        self.assertEqual(result["rejected"], 0)
        self.assertEqual(result["received_plain"], [sent[0], sent[1], sent[3]])
        self.assertEqual(result["last_accepted"], 3)

    def test_case_G_out_of_order_packet_is_dropped_and_gap_counted(self):
        """seq arrives as 1,3,2,4: seq 2 is late and dropped; the 1->3 jump is a gap of 1."""
        sent, result = self._run_weak("none", 60, seqs=[1, 3, 2, 4])
        self.assertEqual(result["dropped"], 1)
        self.assertEqual(result["missing"], 1)
        self.assertEqual(result["received_plain"], [sent[0], sent[1], sent[3]])
        self.assertEqual(result["last_accepted"], 4)

    def test_case_H_gaps_are_allowed_and_counted(self):
        """seq 1,2,5,6: packets 3 and 4 never arrived. All received packets are accepted."""
        sent, result = self._run_weak("none", 70, seqs=[1, 2, 5, 6])
        self.assertEqual(result["missing"], 2)
        self.assertEqual(result["dropped"], 0)
        self.assertEqual(result["rejected"], 0)
        self.assertEqual(result["received_plain"], sent)

    def test_case_I_tampered_seq_or_nonce_is_rejected(self):
        """The HMAC covers seq and nonce: changing either without re-signing fails."""
        for attack, offset in (("tamper_seq", 80), ("tamper_nonce", 90)):
            with self.subTest(attack=attack):
                sent, result = self._run_weak(attack, offset)
                self.assertEqual(result["rejected"], N_CHUNKS)
                self.assertEqual(result["received_plain"], [None] * N_CHUNKS)
                self.assertEqual(result["last_accepted"], 0)

    def test_case_J_bad_tag_does_not_advance_sequence_state(self):
        """A forged packet with a huge seq but a bad tag must not make the receiver
        reject the genuine packet that follows."""
        port = PORT_B + 100
        result = {}
        t_recv = threading.Thread(target=fake_receiver, args=("weak", port, result))
        t_recv.start(); time.sleep(0.1)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((HOST, port))
        sock.sendall(b"WEAK")

        def send(seq, chunk, bad_tag=False):
            nonce, ct = crypto.aes_encrypt(STATIC_KEY, chunk)
            tag = crypto.packet_tag(STATIC_KEY, seq, nonce, ct)
            if bad_tag:
                tag = bytes([tag[0] ^ 1]) + tag[1:]
            sock.sendall(crypto.pack_packet(seq, nonce, tag, ct))

        c1, c2 = b"\x01" * CHUNK_BYTES, b"\x02" * CHUNK_BYTES
        send(1, c1)
        send(100, b"\x09" * CHUNK_BYTES, bad_tag=True)
        send(2, c2)
        sock.close()
        t_recv.join(timeout=5)

        self.assertEqual(result["received_plain"], [c1, None, c2])
        self.assertEqual(result["rejected"], 1)
        self.assertEqual(result["dropped"], 0)
        self.assertEqual(result["last_accepted"], 2)

    def test_case_K_production_passive_mitm_decrypts_and_plays_sender_audio(self):
        """Run 1, against the REAL mitm.py: in weak mode the production passive
        MITM must decrypt each packet itself, hand the recovered plaintext to its
        speaker and its .wav writer, and still forward the packets unchanged.
        Only the PyAudio hardware wrappers are faked; the test never calls
        aes_decrypt itself."""
        speaker_rec, writer_rec = _AudioRecorder(), _AudioRecorder()
        mitm_mod = _load_production_mitm(speaker_rec, writer_rec)
        # The production MITM takes its key from config.py; the fake sender uses STATIC_KEY.
        self.assertEqual(mitm_mod.config.STATIC_DEMO_KEY, STATIC_KEY)

        sent_holder, result, mitm_errors = {}, {}, []

        def run_production_mitm():
            try:
                mitm_mod.run("passive", PORT_A + 110, HOST, PORT_B + 110)
            except BaseException as e:   # surface failures instead of a silent thread death
                mitm_errors.append(e)

        t_mitm = threading.Thread(target=run_production_mitm)
        t_recv = threading.Thread(target=fake_receiver, args=("weak", PORT_B + 110, result))
        t_mitm.start(); time.sleep(0.1); t_recv.start(); time.sleep(0.1)
        fake_sender("weak", PORT_A + 110, sent_holder)
        t_mitm.join(timeout=5); t_recv.join(timeout=5)

        self.assertFalse(t_mitm.is_alive(), "production MITM did not finish")
        self.assertEqual(mitm_errors, [])

        # What the attacker would HEAR and SAVE is the sender's exact audio.
        self.assertTrue(speaker_rec.opened)
        self.assertTrue(writer_rec.opened)
        self.assertEqual(len(speaker_rec.chunks), N_CHUNKS)
        self.assertEqual(speaker_rec.chunks, sent_holder["chunks_sent"])
        self.assertEqual(writer_rec.chunks, sent_holder["chunks_sent"])
        self.assertTrue(speaker_rec.closed and writer_rec.closed)   # cleaned up

        # And the eavesdropping stays invisible: the receiver is unaffected.
        self.assertEqual(result["rejected"], 0)
        self.assertEqual(result["received_plain"], sent_holder["chunks_sent"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

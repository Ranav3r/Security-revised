"""
test_crypto.py
===============
Unit tests for common/crypto_utils.py.

Rubric requirement: "Unit test [1 Mark] (case studies >= 5 Cases)".
This file has 8 independent test cases, each testing ONE thing, so you
can quote them individually in your report/PPT ("Test Case 3: wrong key
fails to decrypt correctly", etc.).

Run with:
    python -m unittest tests/test_crypto.py -v
or simply:
    python tests/test_crypto.py
"""
import os
import sys
import tempfile
import time
import unittest
import hashlib
import struct
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
import crypto_utils as crypto  # noqa: E402


class TestAESEncryption(unittest.TestCase):

    def test_case_1_roundtrip_correctness(self):
        """Encrypting then decrypting must return the exact original bytes."""
        key = crypto.generate_aes_key()
        plaintext = os.urandom(4096)  # size of one real audio chunk
        nonce, ciphertext = crypto.aes_encrypt(key, plaintext)
        recovered = crypto.aes_decrypt(key, nonce, ciphertext)
        self.assertEqual(plaintext, recovered)

    def test_case_2_ciphertext_differs_from_plaintext(self):
        """The ciphertext must not reveal the plaintext (not simply equal)."""
        key = crypto.generate_aes_key()
        plaintext = b"\x00" * 4096  # worst case: all-zero audio (silence)
        nonce, ciphertext = crypto.aes_encrypt(key, plaintext)
        self.assertNotEqual(plaintext, ciphertext)

    def test_case_3_wrong_key_fails(self):
        """Decrypting with the WRONG key must NOT return the original data."""
        key1 = crypto.generate_aes_key()
        key2 = crypto.generate_aes_key()
        plaintext = os.urandom(4096)
        nonce, ciphertext = crypto.aes_encrypt(key1, plaintext)
        wrong_result = crypto.aes_decrypt(key2, nonce, ciphertext)
        self.assertNotEqual(plaintext, wrong_result)

    def test_case_4_different_nonce_each_call(self):
        """Every call to aes_encrypt must use a fresh random nonce (CTR-mode safety)."""
        key = crypto.generate_aes_key()
        plaintext = os.urandom(4096)
        nonce1, _ = crypto.aes_encrypt(key, plaintext)
        nonce2, _ = crypto.aes_encrypt(key, plaintext)
        self.assertNotEqual(nonce1, nonce2)

    def test_case_5_same_plaintext_gives_different_ciphertext(self):
        """Because the nonce changes, encrypting the same chunk twice must
        give two DIFFERENT ciphertexts (this is what stops an attacker
        from spotting repeated silence/words by comparing ciphertexts)."""
        key = crypto.generate_aes_key()
        plaintext = b"\x01\x02" * 2048
        _, ct1 = crypto.aes_encrypt(key, plaintext)
        _, ct2 = crypto.aes_encrypt(key, plaintext)
        self.assertNotEqual(ct1, ct2)


class TestHMACIntegrity(unittest.TestCase):

    def test_case_6_valid_tag_verifies(self):
        """A correct, untouched HMAC tag must verify successfully."""
        key = crypto.generate_aes_key()
        data = os.urandom(4096)
        tag = crypto.hmac_tag(key, data)
        self.assertTrue(crypto.hmac_verify(key, data, tag))

    def test_case_7_tampered_data_is_detected(self):
        """Flipping even ONE bit of the ciphertext must make verification fail.
        This is the test case that PROVES the active-MITM attack (Run 2,
        secure mode) is detectable."""
        key = crypto.generate_aes_key()
        data = bytearray(os.urandom(4096))
        tag = crypto.hmac_tag(key, bytes(data))
        data[0] ^= 0xFF  # flip one bit
        self.assertFalse(crypto.hmac_verify(key, bytes(data), tag))


class TestRSAKeyExchange(unittest.TestCase):

    def test_case_8_rsa_wrap_unwrap_roundtrip(self):
        """An AES session key wrapped with the public key must unwrap
        correctly with the matching private key."""
        import tempfile
        import os
        priv_path = os.path.join(tempfile.gettempdir(), "_test_priv.pem")
        pub_path = os.path.join(tempfile.gettempdir(), "_test_pub.pem")
        
        crypto.rsa_generate_keypair(priv_path, pub_path)
        private_key = crypto.rsa_load_private_key(priv_path)
        public_key = crypto.rsa_load_public_key(pub_path)

        session_key = crypto.generate_aes_key()
        wrapped = crypto.rsa_wrap_key(public_key, session_key)
        unwrapped = crypto.rsa_unwrap_key(private_key, wrapped)
        self.assertEqual(session_key, unwrapped)

        os.remove(priv_path)
        os.remove(pub_path)

    def test_case_9_rsa_wrapped_key_not_recoverable_without_private_key(self):
        """Simulates the MITM in secure mode: it sees the wrapped key but
        has no private key, so it cannot possibly recover the session key
        just by looking at the bytes (sanity check: wrapped bytes are not
        the key itself and are a different length)."""
        priv_path = os.path.join(tempfile.gettempdir(), "_test_priv2.pem")
        pub_path = os.path.join(tempfile.gettempdir(), "_test_pub2.pem")
        crypto.rsa_generate_keypair(priv_path, pub_path)
        public_key = crypto.rsa_load_public_key(pub_path)

        session_key = crypto.generate_aes_key()
        wrapped = crypto.rsa_wrap_key(public_key, session_key)

        self.assertNotEqual(wrapped, session_key)
        self.assertEqual(len(wrapped), 256)  # RSA-2048 -> 256-byte ciphertext
        self.assertNotIn(session_key, wrapped)

        os.remove(priv_path)
        os.remove(pub_path)


class FakeSocket:
    """Minimal socket stand-in: recv() serves bytes from a buffer, optionally
    in small pieces to exercise partial-read handling."""

    def __init__(self, data: bytes, max_read: int | None = None):
        self._buf = data
        self._max_read = max_read

    def recv(self, n: int) -> bytes:
        if self._max_read is not None:
            n = min(n, self._max_read)
        chunk, self._buf = self._buf[:n], self._buf[n:]
        return chunk


class TestPacketFraming(unittest.TestCase):

    def test_case_10_pack_unpack_roundtrip(self):
        """pack_packet / unpack_packet must be exact inverses, and the
        4-byte prefix must equal the length of everything after it."""
        seq = 42
        nonce = os.urandom(16)
        tag = os.urandom(32)
        ciphertext = os.urandom(4096)
        packet = crypto.pack_packet(seq, nonce, tag, ciphertext)

        (length,) = struct.unpack("!I", packet[:4])
        self.assertEqual(length, len(packet) - 4)
        self.assertEqual(length, 16 + 8 + 32 + 4096)

        got = crypto.unpack_packet(packet[4:])
        self.assertEqual((seq, nonce, tag, ciphertext), got)

    def test_case_12_field_layout_and_big_endian_seq(self):
        """Layout is nonce | seq (8B big-endian) | tag | ciphertext."""
        nonce, tag, ciphertext = os.urandom(16), os.urandom(32), os.urandom(64)
        body = crypto.pack_packet(0x0102030405060708, nonce, tag, ciphertext)[4:]
        self.assertEqual(body[:16], nonce)
        self.assertEqual(body[16:24], bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        self.assertEqual(body[24:56], tag)
        self.assertEqual(body[56:], ciphertext)

    def test_case_13_pack_rejects_invalid_fields(self):
        nonce, tag, ct = os.urandom(16), os.urandom(32), os.urandom(64)
        with self.assertRaises(ValueError):
            crypto.pack_packet(1, os.urandom(15), tag, ct)
        with self.assertRaises(ValueError):
            crypto.pack_packet(1, nonce, os.urandom(31), ct)
        with self.assertRaises(ValueError):
            crypto.pack_packet(-1, nonce, tag, ct)
        with self.assertRaises(ValueError):
            crypto.pack_packet(2**64, nonce, tag, ct)
        with self.assertRaises(ValueError):  # body would exceed the cap
            crypto.pack_packet(1, nonce, tag, os.urandom(crypto.MAX_PACKET_BODY))

    def test_case_14_unpack_enforces_body_bounds(self):
        with self.assertRaises(crypto.ProtocolError):
            crypto.unpack_packet(b"\x00" * (crypto.PACKET_OVERHEAD - 1))
        with self.assertRaises(crypto.ProtocolError):
            crypto.unpack_packet(b"\x00" * (crypto.MAX_PACKET_BODY + 1))
        # Boundaries themselves are accepted.
        crypto.unpack_packet(b"\x00" * crypto.PACKET_OVERHEAD)
        crypto.unpack_packet(b"\x00" * crypto.MAX_PACKET_BODY)

    def test_case_15_recv_packet_rejects_bad_length_before_reading_body(self):
        """Only the 4-byte header is available. A ProtocolError (not the
        'socket closed' ConnectionError) proves the length was rejected
        without attempting to read the body."""
        for bad in (0, crypto.PACKET_OVERHEAD - 1,
                    crypto.MAX_PACKET_BODY + 1, 0xFFFFFFFF):
            with self.subTest(length=bad):
                sock = FakeSocket(struct.pack("!I", bad))
                with self.assertRaises(crypto.ProtocolError):
                    crypto.recv_packet(sock)

    def test_case_16_recv_packet_handles_partial_reads_and_max_size(self):
        nonce, tag, ct = os.urandom(16), os.urandom(32), os.urandom(4096)
        packet = crypto.pack_packet(7, nonce, tag, ct)
        body = crypto.recv_packet(FakeSocket(packet, max_read=5))
        self.assertEqual(crypto.unpack_packet(body), (7, nonce, tag, ct))

        max_body = os.urandom(crypto.MAX_PACKET_BODY)
        packet = struct.pack("!I", len(max_body)) + max_body
        self.assertEqual(crypto.recv_packet(FakeSocket(packet)), max_body)


class TestPacketAuthentication(unittest.TestCase):

    def test_case_17_tag_covers_seq_nonce_and_ciphertext(self):
        """The tag must bind seq, nonce AND ciphertext: changing any one fails."""
        key = crypto.generate_aes_key()
        seq, nonce, ct = 5, os.urandom(16), os.urandom(4096)
        tag = crypto.packet_tag(key, seq, nonce, ct)

        # Pins the exact construction: HMAC(key, seq || nonce || ciphertext).
        self.assertEqual(tag, crypto.hmac_tag(key, struct.pack("!Q", seq) + nonce + ct))

        self.assertTrue(crypto.packet_verify(key, seq, nonce, ct, tag))
        self.assertFalse(crypto.packet_verify(key, seq + 1, nonce, ct, tag))
        bad_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
        self.assertFalse(crypto.packet_verify(key, seq, bad_nonce, ct, tag))
        bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
        self.assertFalse(crypto.packet_verify(key, seq, nonce, bad_ct, tag))

    def test_case_18_wrong_key_fails_packet_verify(self):
        k1, k2 = crypto.generate_aes_key(), crypto.generate_aes_key()
        nonce, ct = os.urandom(16), os.urandom(128)
        tag = crypto.packet_tag(k1, 1, nonce, ct)
        self.assertFalse(crypto.packet_verify(k2, 1, nonce, ct, tag))


class TestFingerprint(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        cls.key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()

    def test_case_19_fingerprint_is_sha256_of_der_spki(self):
        from cryptography.hazmat.primitives import serialization
        der = self.key_a.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fp = crypto.public_key_fingerprint(self.key_a)
        self.assertEqual(fp, hashlib.sha256(der).hexdigest())
        self.assertEqual(len(fp), 64)
        self.assertEqual(fp, fp.lower())

    def test_case_20_accepts_case_and_colon_formats(self):
        fp = crypto.public_key_fingerprint(self.key_a)
        colon = ":".join(fp[i:i + 2] for i in range(0, 64, 2))
        for variant in (fp, fp.upper(), colon, colon.upper(), "  " + fp + "\n"):
            with self.subTest(variant=variant[:12]):
                self.assertTrue(crypto.fingerprint_matches(self.key_a, variant))

    def test_case_21_other_key_or_altered_value_does_not_match(self):
        fp_a = crypto.public_key_fingerprint(self.key_a)
        self.assertFalse(crypto.fingerprint_matches(self.key_b, fp_a))
        flipped = ("0" if fp_a[0] != "0" else "1") + fp_a[1:]
        self.assertFalse(crypto.fingerprint_matches(self.key_a, flipped))

    def test_case_22_malformed_fingerprint_raises(self):
        fp = crypto.public_key_fingerprint(self.key_a)
        for bad in ("", "abcd", fp[:-1], fp + "0", "z" * 64):
            with self.subTest(bad=bad[:12]):
                with self.assertRaises(ValueError):
                    crypto.fingerprint_matches(self.key_a, bad)

class TestPacketAcceptance(unittest.TestCase):

    def setUp(self):
        self.key = crypto.generate_aes_key()

    def _packet(self, seq, key=None):
        """Build (seq, nonce, ciphertext, tag) the way the sender does."""
        key = key or self.key
        nonce, ct = crypto.aes_encrypt(key, os.urandom(256))
        return seq, nonce, ct, crypto.packet_tag(key, seq, nonce, ct)

    def _check(self, packet, last_accepted):
        seq, nonce, ct, tag = packet
        return crypto.check_packet(self.key, seq, nonce, ct, tag, last_accepted)

    def test_case_23_first_packet_is_accepted(self):
        d = self._check(self._packet(1), last_accepted=0)
        self.assertEqual(d.status, crypto.PACKET_ACCEPTED)
        self.assertEqual(d.missing, 0)

    def test_case_24_bad_hmac_is_rejected_before_sequence_check(self):
        # Wrong key, seq far ahead: rejected as bad HMAC, no gap reported.
        d = self._check(self._packet(500, key=crypto.generate_aes_key()), last_accepted=0)
        self.assertEqual(d, crypto.PacketDecision(crypto.PACKET_BAD_HMAC, 0))
        # Tampered ciphertext with an old seq: still bad HMAC, not "dropped".
        seq, nonce, ct, tag = self._packet(3)
        bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
        d = self._check((seq, nonce, bad_ct, tag), last_accepted=10)
        self.assertEqual(d.status, crypto.PACKET_BAD_HMAC)

    def test_case_25_duplicate_and_out_of_order_are_dropped(self):
        for seq in (5, 4, 1):   # replay of last accepted, then older packets
            with self.subTest(seq=seq):
                d = self._check(self._packet(seq), last_accepted=5)
                self.assertEqual(d.status, crypto.PACKET_DROPPED)
                self.assertEqual(d.missing, 0)

    def test_case_26_gap_is_accepted_and_counted(self):
        d = self._check(self._packet(7), last_accepted=3)
        self.assertEqual(d.status, crypto.PACKET_ACCEPTED)
        self.assertEqual(d.missing, 3)   # seq 4, 5, 6 were skipped

    def test_case_27_forged_packet_does_not_block_real_traffic(self):
        """Simulates the receiver loop: a forged huge-seq packet must not
        advance last_accepted, so genuine packets are still accepted."""
        last_accepted = 0
        forged = self._packet(crypto.MAX_SEQ, key=crypto.generate_aes_key())
        d = self._check(forged, last_accepted)
        if d.status == crypto.PACKET_ACCEPTED:
            last_accepted = forged[0]
        self.assertEqual(d.status, crypto.PACKET_BAD_HMAC)
        self.assertEqual(last_accepted, 0)

        d = self._check(self._packet(1), last_accepted)
        self.assertEqual(d.status, crypto.PACKET_ACCEPTED)

class TestHandshakeValidation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.size = cls.priv.key_size // 8   # 256

    def test_case_28_recv_wrapped_key_accepts_exact_length_with_partial_reads(self):
        blob = os.urandom(self.size)
        data = self.size.to_bytes(4, "big") + blob
        got = crypto.recv_wrapped_key(FakeSocket(data, max_read=7), self.size)
        self.assertEqual(got, blob)

    def test_case_29_recv_wrapped_key_rejects_wrong_length_before_body(self):
        """Only the 4-byte header is available, so a ProtocolError (not the
        'socket closed' ConnectionError) proves the body was never read."""
        for bad in (0, self.size - 1, self.size + 1, 0xFFFFFFFF):
            with self.subTest(length=bad):
                with self.assertRaises(crypto.ProtocolError):
                    crypto.recv_wrapped_key(FakeSocket(bad.to_bytes(4, "big")), self.size)

    def test_case_30_unwrap_session_key_roundtrip(self):
        key = crypto.generate_aes_key()
        wrapped = crypto.rsa_wrap_key(self.priv.public_key(), key)
        self.assertEqual(crypto.unwrap_session_key(self.priv, wrapped), key)

    def test_case_31_unwrap_session_key_rejects_bad_input(self):
        good_key = crypto.generate_aes_key()
        cases = {
            "random bytes, right size": os.urandom(self.size),
            "wrong ciphertext size": os.urandom(self.size - 1),
            "wrapped for a different key pair": crypto.rsa_wrap_key(self.other.public_key(), good_key),
            "16-byte key wrapped correctly": crypto.rsa_wrap_key(self.priv.public_key(), os.urandom(16)),
        }
        for name, wrapped in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(crypto.ProtocolError):
                    crypto.unwrap_session_key(self.priv, wrapped)

class TestReceiverFingerprintCheck(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        cls.fp = crypto.public_key_fingerprint(cls.key)

    def test_case_32_correct_fingerprint_passes(self):
        colon = ":".join(self.fp[i:i + 2] for i in range(0, 64, 2))
        for variant in (self.fp, self.fp.upper(), colon):
            with self.subTest(variant=variant[:12]):
                self.assertIsNone(crypto.check_receiver_fingerprint(self.key, variant))

    def test_case_33_missing_fingerprint_raises(self):
        for missing in (None, "", "   "):
            with self.subTest(value=missing):
                with self.assertRaises(ValueError) as cm:
                    crypto.check_receiver_fingerprint(self.key, missing)
                self.assertIn("required", str(cm.exception))

    def test_case_34_malformed_fingerprint_raises(self):
        for bad in ("abc", self.fp[:-1], self.fp + "0", "z" * 64):
            with self.subTest(bad=bad[:12]):
                with self.assertRaises(ValueError) as cm:
                    crypto.check_receiver_fingerprint(self.key, bad)
                self.assertIn("invalid", str(cm.exception))

    def test_case_35_mismatched_fingerprint_raises(self):
        flipped = ("0" if self.fp[0] != "0" else "1") + self.fp[1:]
        for wrong in (crypto.public_key_fingerprint(self.other), flipped):
            with self.subTest(wrong=wrong[:12]):
                with self.assertRaises(ValueError) as cm:
                    crypto.check_receiver_fingerprint(self.key, wrong)
                self.assertIn("MISMATCH", str(cm.exception))
                   
class TestPerformance(unittest.TestCase):

    def test_case_11_aes_fast_enough_for_realtime_audio(self):
        """One audio chunk is ~0.128s of audio (2048 samples @ 16kHz).
        Encryption of one chunk must take much less than 0.128s, or the
        stream would lag and audio would stutter. This test proves AES
        is fast enough for real-time use (unlike RSA, which could NOT
        pass this test if used directly on audio chunks)."""
        key = crypto.generate_aes_key()
        chunk = os.urandom(4096)  # matches audio_io.RAW_CHUNK_BYTES

        start = time.time()
        for _ in range(100):
            nonce, ct = crypto.aes_encrypt(key, chunk)
            crypto.aes_decrypt(key, nonce, ct)
        elapsed_per_chunk = (time.time() - start) / 100

        self.assertLess(elapsed_per_chunk, 0.01,  # must be well under 128 ms
                         f"AES took {elapsed_per_chunk*1000:.3f} ms per chunk, "
                         f"too slow for real-time audio")


if __name__ == "__main__":
    unittest.main(verbosity=2)

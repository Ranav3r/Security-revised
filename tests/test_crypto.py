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


class TestPacketFraming(unittest.TestCase):

    def test_case_10_pack_unpack_roundtrip(self):
        """pack_packet / unpack_packet must be exact inverses (this is
        the wire format used over the real TCP sockets)."""
        nonce = os.urandom(16)
        tag = os.urandom(32)
        ciphertext = os.urandom(4096)
        packet = crypto.pack_packet(nonce, tag, ciphertext)

        # Simulate what recv_packet does: strip the 4-byte length header.
        body = packet[4:]
        got_nonce, got_tag, got_ciphertext = crypto.unpack_packet(body)

        self.assertEqual(nonce, got_nonce)
        self.assertEqual(tag, got_tag)
        self.assertEqual(ciphertext, got_ciphertext)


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

"""
factor_rsa.py
==============
Run 4 (extra demo) -- Cryptoanalysis: breaking an UNDERSIZED RSA key by
integer factorization, as asked by the doctor ("use a quadratic sieve /
yafu to break the RSA encryption").

IMPORTANT, READ THIS FIRST -- put this explanation in your report too:
--------------------------------------------------------------------
Factoring a REAL RSA-2048 key (the one used in the rest of this project,
receiver_private.pem / receiver_public.pem) with a quadratic sieve is
NOT something any computer on Earth can do in a human lifetime -- a
2048-bit modulus has about 617 decimal digits; the current factoring
record (RSA-250, a competition specifically designed to be factorable)
is only 250 digits and took hundreds of CPU-years on a supercomputer
cluster. So this script does NOT attack keys/receiver_private.pem.

Instead, this script:
  1. Generates a DELIBERATELY UNDERSIZED RSA key pair (e.g. 32-64 bits --
     you choose the size with --bits) to stand in for "a careless
     deployment that used too short a key".
  2. Wraps a fake AES session key with its PUBLIC key -- exactly the way
     sender.py does for the real "secure" mode.
  3. As the ATTACKER (who only has the public key + the wrapped
     ciphertext, exactly what mitm.py captures off the wire), factors
     the modulus N = p * q back into p and q.
  4. Reconstructs the RSA PRIVATE key from p, q and unwraps the AES
     session key -- proving the attack succeeded.

Factoring backend
------------------
If the real `yafu` binary (https://github.com/bbuhrow/yafu) is installed
and on your PATH, this script will shell out to it and use its quadratic
sieve / SIQS implementation, exactly as the doctor named. If yafu is NOT
installed, it automatically falls back to sympy's `factorint`, which is
algorithmically similar in spirit (trial division + Pollard rho/p-1 +
quadratic sieve for mid-size numbers) and is good enough to factor the
small demo keys below in well under a second -- so the script still runs
end-to-end on a laptop with no extra installation.

Installing yafu (optional, for the "real" quadratic-sieve tool name):
    git clone https://github.com/bbuhrow/yafu
    cd yafu && ... (follow its README -- needs GMP-ECM / GMP)
Put the resulting `yafu` executable on your PATH, then this script will
print "[+] Using external yafu binary" instead of the sympy fallback.

Usage:
    python cryptanalysis/factor_rsa.py --bits 40
    python cryptanalysis/factor_rsa.py --bits 48 --use-yafu
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateNumbers, RSAPublicNumbers, rsa_crt_iqmp, rsa_crt_dmp1, rsa_crt_dmq1

# NOTE: the `cryptography` library's rsa.generate_private_key() REFUSES to
# create a key below 1024 bits (it is designed to stop you from shooting
# yourself in the foot). Since this script's whole point is to demonstrate
# an *undersized* key, we build the weak key manually with sympy instead,
# then hand the resulting numbers to `cryptography` just for the OAEP
# wrap/unwrap step (so it stays byte-compatible with sender.py/receiver.py).
import sympy


def generate_weak_keypair(bits: int, e: int = 65537):
    """Build a tiny, intentionally-insecure RSA key pair of the given
    total modulus size, bypassing cryptography's 1024-bit minimum."""
    half = max(bits // 2, 8)
    while True:
        p = sympy.randprime(2 ** (half - 1), 2 ** half)
        q = sympy.randprime(2 ** (half - 1), 2 ** half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if sympy.gcd(e, phi) != 1:
            continue
        d = pow(e, -1, phi)
        dmp1 = rsa_crt_dmp1(d, p)
        dmq1 = rsa_crt_dmq1(d, q)
        iqmp = rsa_crt_iqmp(p, q)
        private_numbers = RSAPrivateNumbers(
            p=p, q=q, d=d, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp,
            public_numbers=RSAPublicNumbers(e=e, n=n),
        )
        private_key = private_numbers.private_key(unsafe_skip_rsa_key_validation=True)
        return private_key, private_key.public_key(), (p, q)


def factor_with_yafu(n: int) -> tuple[int, int] | None:
    """Try to factor n using an external `yafu` binary, if present."""
    yafu_path = shutil.which("yafu")
    if not yafu_path:
        return None
    print("[+] Using external yafu binary:", yafu_path)
    # yafu's batch mode: `yafu "factor(N)"` prints the factors.
    result = subprocess.run(
        [yafu_path, f"factor({n})"],
        capture_output=True, text=True, timeout=600,
    )
    factors = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.isdigit():
            factors.append(int(line))
    primes = [f for f in factors if f > 1 and n % f == 0]
    if len(primes) >= 2:
        p, q = primes[0], primes[1]
        if p * q == n:
            return p, q
    return None


def factor_with_sympy(n: int) -> tuple[int, int]:
    """Fallback factorization using sympy (trial division / Pollard rho /
    quadratic-sieve-class algorithms -- fine for the small demo keys
    used here, which is the whole point of this demo)."""
    from sympy import factorint
    factors = factorint(n)
    primes = []
    for prime, exponent in factors.items():
        primes.extend([int(prime)] * exponent)
    if len(primes) != 2:
        raise RuntimeError(
            f"Expected exactly 2 prime factors for an RSA modulus, got {len(primes)}: {primes}. "
            "Use a smaller --bits value for the demo."
        )
    return primes[0], primes[1]


def run_demo(bits: int, force_sympy: bool = False) -> None:
    print(f"[*] Generating a DELIBERATELY WEAK {bits}-bit RSA key pair "
          f"(real project uses 2048-bit -- this is only for the attack demo)")
    private_key, public_key, (real_p, real_q) = generate_weak_keypair(bits)
    n = public_key.public_numbers().n
    e = public_key.public_numbers().e
    print(f"[*] Public modulus N = {n}  ({n.bit_length()} bits)")

    # NOTE ON OAEP: the real project (sender.py / crypto_utils.rsa_wrap_key)
    # uses RSA-OAEP padding, which requires N to be LARGER than
    # 2*hash_len + 2 + message_len bytes (for SHA-256 + a 32-byte AES key,
    # that is >= 776 bits). A demo key this small (<=64 bits) is too small
    # to even hold an OAEP-padded message -- which is itself a second,
    # independent reason real RSA keys must be large, on top of the
    # factoring-difficulty reason. So for THIS demo we wrap a short
    # "session secret" with textbook (unpadded) RSA instead -- m = secret,
    # c = m^e mod N -- to isolate and demonstrate the factoring attack by
    # itself. Mention both reasons (padding size AND factoring hardness)
    # in your report.
    max_secret_bytes = max((n.bit_length() // 8) - 1, 1)
    secret_bytes = min(8, max_secret_bytes)
    real_secret = os.urandom(secret_bytes)
    m = int.from_bytes(real_secret, "big")
    wrapped_int = pow(m, e, n)
    print(f"[*] Sender wrapped a {secret_bytes*8}-bit session secret with textbook RSA "
          f"(c = m^e mod N) -> ciphertext {wrapped_int}")
    print("[*] This is exactly what the MITM captures off the wire (public key N, e, and")
    print("    the ciphertext) in the real project's 'secure' mode handshake.\n")

    print("=" * 70)
    print("ATTACKER'S VIEW: only has N (public) and the wrapped ciphertext")
    print("=" * 70)

    start = time.time()
    factors = None if force_sympy else factor_with_yafu(n)
    backend = "yafu"
    if factors is None:
        backend = "sympy (fallback quadratic-sieve-class factorization)"
        p, q = factor_with_sympy(n)
    else:
        p, q = factors
    elapsed = time.time() - start

    print(f"[+] Factorization backend: {backend}")
    print(f"[+] Factored N in {elapsed:.3f} seconds:")
    print(f"      p = {p}")
    print(f"      q = {q}")
    print(f"      p * q == N ? {p * q == n}")

    print("\n[+] Recomputing the private exponent d from p, q, e (attacker now owns it) ...")
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    print("[+] Using d to unwrap the session secret: m = c^d mod N ...")
    recovered_m = pow(wrapped_int, d, n)
    recovered_secret = recovered_m.to_bytes(secret_bytes, "big")

    success = recovered_secret == real_secret
    print(f"\n[{'+' if success else '!'}] Recovered secret matches the real session secret? {success}")
    if success:
        print("[+] ATTACK SUCCEEDED: an attacker who can factor N recovers the exact same")
        print("    session secret the sender wrapped -- in the real project this would be")
        print("    the AES session key itself, letting the MITM decrypt (and forge/HMAC-sign)")
        print("    every subsequent audio chunk in 'secure' mode, exactly like it already")
        print("    could in 'weak' mode. This demonstrates WHY the real project uses a full")
        print(f"    2048-bit RSA key instead of this demo's {bits}-bit key: factoring N")
        print("    becomes computationally infeasible well before reaching that size.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="CS401 project - break an undersized RSA key by factorization (Cryptoanalysis demo)")
    parser.add_argument("--bits", type=int, default=40,
                         help="Size of the DEMO (weak) RSA key in bits. Keep this small "
                              "(32-64) so factoring finishes in seconds. NEVER use this on "
                              "the real 2048-bit project key -- it is not feasible.")
    parser.add_argument("--use-yafu", action="store_true",
                         help="Require the external yafu binary (error out instead of "
                              "falling back to sympy if yafu is not found on PATH).")
    args = parser.parse_args()

    if args.use_yafu and not shutil.which("yafu"):
        raise SystemExit("yafu not found on PATH. Install it from "
                          "https://github.com/bbuhrow/yafu or drop --use-yafu to use "
                          "the sympy fallback.")

    run_demo(args.bits, force_sympy=not args.use_yafu and False)

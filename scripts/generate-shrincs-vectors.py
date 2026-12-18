"""Generate local test fixtures with the BIP 363 draft's Python reference.

Use Python 3.10+ with an unmodified local copy of
https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/impl/shrincs.py

    python3 scripts/generate-shrincs-vectors.py /path/to/shrincs.py

All seeds, keys, and randomizers here are public test data.
"""

import hashlib
import json
import sys
from pathlib import Path
from types import ModuleType

REFERENCE_SHA256 = "c52077fb67f1df92efee6bdbacecb6b286caf2c7f777543a455d9efe2d5010f4"
OUTPUT = Path(__file__).resolve().parents[1] / "tests/vectors/shrincs-vectors.json"


def load_reference(path):
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != REFERENCE_SHA256:
        raise SystemExit("Expected the pinned BIP 363 reference (LF line endings)")
    ref = ModuleType("shrincs")
    exec(compile(source, str(path), "exec"), ref.__dict__)
    return ref


def vectors(ref):
    # Each key uses a distinct public seed. A null counter requests stateless signing.
    for offset, structure, cases in [
        (0, "0003", [
            (None, b"stateless", b"fips-crypto", None),
            (0, b"", b"", None),
            (2, b"right", b"\xff", None),
            (3, b"left", b"\x00", None),
        ]),
        (48, "00ff", [
            (None, b"", bytes(range(255)), bytes(range(240, 256))),
            # Depths 9, 17, 25 and 255 test index widths and the 32-bit cap.
            (8, b"two bytes", b"", None),
            (16, b"three bytes", b"", None),
            (24, b"four bytes", b"", None),
            (254, b"deepest", bytes(range(255)), None),
        ]),
        # A balanced tree with a non-palindromic two-byte index (0x015a).
        (96, "0109", [(346, bytes(range(32)), b"\x00\xff", None)]),
    ]:
        seed = bytes(range(offset, offset + 48))
        sk, pk = ref.shrincs_keygen(seed, bytes.fromhex(structure))
        if ref.shrincs_pubkey_from_seckey(sk) != pk:
            raise ValueError("Public key mismatch")
        for counter, message, context, rand in cases:
            sig = ref.shrincs_sign(message, context, sk, counter, rand)
            if not isinstance(sig, bytes) or not ref.shrincs_verify(message, sig, context, pk):
                raise ValueError("Reference signature failed verification")
            if (sig[0] == 255) != (counter is None):
                raise ValueError("Unexpected signing path")
            path = "stateless" if counter is None else f"counter-{counter}"
            yield {
                "name": f"SHRINCS-{structure}-{path}",
                "seed": seed.hex(),
                "structure": structure,
                "secretKey": sk.hex(),
                "publicKey": pk.hex(),
                "message": message.hex(),
                "context": context.hex(),
                "counter": counter,
                "optRand": rand.hex() if rand is not None else None,
                "signature": sig.hex(),
            }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    reference = load_reference(Path(sys.argv[1]))
    OUTPUT.write_bytes((json.dumps(list(vectors(reference)), indent=2) + "\n").encode())

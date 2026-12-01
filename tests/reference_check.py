"""Independent check of the public demo with Python and cryptography (optional)."""
from base64 import urlsafe_b64decode
from hashlib import sha256
from pathlib import Path
from itertools import combinations
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

root = Path(__file__).resolve().parents[1] / 'examples'
folder = root / 'demo'

def multiply(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return result

def inverse(x):
    assert x
    # In GF(256), x**254 is the multiplicative inverse of nonzero x.
    result = 1
    for _ in range(254):
        result = multiply(result, x)
    return result

def recover(parts):
    key = bytearray(32)
    for i, current in enumerate(parts):
        weight = 1
        for j, other in enumerate(parts):
            if i != j:
                weight = multiply(weight, multiply(other[-1], inverse(current[-1] ^ other[-1])))
        for pos, byte in enumerate(current[:-1]):
            key[pos] ^= multiply(weight, byte)
    return bytes(key)

data = (folder / 'example.sfs').read_bytes()
assert data[:6] == b'SFS1\x03\x05'
shares = []
for p in sorted(folder.glob('share-*.txt')):
    magic, ident, encoded = p.read_text().strip().split(':')
    assert magic == 'SFS1' and bytes.fromhex(ident) == data[6:22]
    shares.append(urlsafe_b64decode(encoded))
original = (root / 'пример.txt').read_bytes()
count = 0
for parts in combinations(shares, 3):
    key = recover(parts)
    clear = AESGCM(key).decrypt(data[22:34], data[34:], data[:34])
    size = int.from_bytes(clear[:2], 'big')
    assert clear[2:2 + size].decode('utf-8') == 'пример.txt'
    assert clear[2 + size:] == original
    count += 1
assert count == 10
print(f'{count} / 10 независимых восстановлений. SHA-256: {sha256(original).hexdigest()}')

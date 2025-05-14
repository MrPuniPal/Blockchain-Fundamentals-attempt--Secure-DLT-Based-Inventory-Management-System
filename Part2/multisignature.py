import os
import json
from hashlib import md5

def egcd(a, b):
    # Extended GCD: returns (g, x, y) such that a times x + b times y = g, therefore g = gcd(a, b)
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(e, phi):
    # Return d such that e*d = 1 (mod phi)
    g, x, y = egcd(e, phi)
    if g != 1:
        raise ValueError("e and phi(n) are not coprime")
    return x % phi

def load_pkg():
    # load from keys1 p q e to find n phi and d
    fn = os.path.join('keys1', 'pkg.json')
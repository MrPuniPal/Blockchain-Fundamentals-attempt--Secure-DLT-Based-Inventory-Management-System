
import os
import json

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

def get_keys(inv):
    # Reads keys(folder name)/InventoryXKey.json (p, q, e),
    # computes n = p*q, phi = (p minus 1) * (q minus 1), d = e^(-1) mod phi,
    # returns (n, e), (n, d), public priavte keyss, private key should be d in output
    base = os.path.dirname(__file__)
    fn = os.path.join(base, 'keys', f'{inv}Key.json')
    with open(fn) as f:
        data = json.load(f) # opens up file name by input
    p, q, e = int(data['p']), int(data['q']), int(data['e'])
    n = p * q
    phi = (p-1)*(q-1)
    d = modinv(e, phi)
    return (n, e), (n, d)

def sign(message_bytes, priv):
    # Compute signature s = m^d mod n.
    m = int.from_bytes(message_bytes, 'big')
    s = pow(m, priv[1], priv[0]) # priv1 gives d while priv0 gives n
    return hex(s)

def verify(message_bytes, sig_hex, pub):
    # Check that sig^e mod n == m
    m = int.from_bytes(message_bytes, 'big')
    s = int(sig_hex, 16)
    return pow(s, pub[1], pub[0]) == m #pub 1 gives e while pub 0 gives n

print(">>> RSAstuff contents after definitions:", dir())
# checking content within RSAstuff, cause of errors and stuff, need to check content

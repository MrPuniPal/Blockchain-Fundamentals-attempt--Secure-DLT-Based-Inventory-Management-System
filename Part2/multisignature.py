import os
import json
from hashlib import md5

# RSA helpers sanme from part 1
def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(e, phi):
    g, x, _ = egcd(e, phi)
    if g != 1:
        raise ValueError("e and phi are not coprime")
    return x % phi

# PKG key setup 
def load_pkg():
    # ALWAYS load pkg.json from the same folder as this file // this is done since it wasnt reading the def so we did this to help the apppp read the def
    base = os.path.dirname(os.path.abspath(__file__))
    fn = os.path.join(base, 'keys1', 'pkg.json') # fn means file name if you didnt now and f means file
    # DEBUG: print to stderr so we know exactly which file we're opening
    import sys
    print(f"[MULTI] loading pkg.json from: {fn}", file=sys.stderr)
    data = json.load(open(fn, 'r'))
    p, q, e = int(data['p']), int(data['q']), int(data['e'])
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return {'n':n, 'e':e, 'd':d, 'phi':phi}

# Identity n secret keys 
def load_identities():
    # same thing as above
    base = os.path.dirname(os.path.abspath(__file__))
    identities = {}

    for L in ['A','B','C','D']:
        # 1. load the ID file and grab its single integer
        id_fn = os.path.join(base, 'keys1', f'inventory{L}ID.json')
        id_data = json.load(open(id_fn, 'r'))
        # extract the one integer value in the dict
        ID_val = next(v for v in id_data.values() if isinstance(v, int))

        # 2. load the random file and grab its one integer
        rand_fn = os.path.join(base, 'keys1', f'random{L}.json')
        rand_data = json.load(open(rand_fn, 'r'))
        RAND_val = next(v for v in rand_data.values() if isinstance(v, int))

        identities[f'Inventory{L}'] = {
            'ID': ID_val,
            'rand': RAND_val
        }

    return identities


def derive_secret_keys(pkg, identities):
    SKs = {}
    n, d = pkg['n'], pkg['d']
    for node, meta in identities.items():
        SKs[node] = pow(meta['ID'], d, n)
    return SKs

# Hash-to-int for multisig 
def hash_to_int(s):
    h = md5(s.encode('utf-8')).hexdigest()
    return int(h, 16)

#  Harn multisignature 
def harn_sign(pkg, identities, SKs, message):
    n, e = pkg['n'], pkg['e']
    # 1. compute t_i = r_i^e mod n
    tis = { node: pow(meta['rand'], e, n)
            for node, meta in identities.items() }
    # 2. aggggregate T
    T = 1
    for t in tis.values():
        T = (T * t) % n
    # 3. H = H(T || message)
    H = hash_to_int(f"{T}|{message}")
    # 4. compute s_i = SK_i * r_i^H mod n
    sis = {}
    for node, meta in identities.items():
        sis[node] = (SKs[node] * pow(meta['rand'], H, n)) % n
    # 5. aggggregate S
    S = 1
    for s in sis.values():
        S = (S * s) % n
    return T, S, tis, sis

def harn_verify(pkg, identities, message, T, S):
    n, e = pkg['n'], pkg['e']
    lhs  = pow(S, e, n)
    H    = hash_to_int(f"{T}|{message}")
    # compute aggergated ID_i * T^H
    prod_ID = 1
    for meta in identities.values():
        prod_ID = (prod_ID * meta['ID']) % n
    rhs = (prod_ID * pow(T, H, n)) % n
    return lhs == rhs

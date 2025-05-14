import os
import json
from hashlib import md5

# RSA helper functions
def egcd(a, b):
    # same thing for part 1 here we do thsi for pkg stuff
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(e, phi):
    # same as part 1
    g, x, _ = egcd(e, phi)
    if g != 1:
        raise ValueError("e and phi are not coprime")
    return x % phi

# PKG key setup 

def load_pkg():
    # get n phi d and load from keys1 for pkg info
    fn = os.path.join('keys1', 'pkg.json')
    data = json.load(open(fn))
    p, q, e = int(data['p']), int(data['q']), int(data['e'])
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return {'p': p, 'q': q, 'e': e, 'n': n, 'phi': phi, 'd': d}

# Hash-to-integer

def hash_to_int(s): # s is string for what the user input and etc...
    h = md5(s.encode('utf-8')).hexdigest()
    return int(h, 16)

# ─── Load each node’s identity & random seeds from keys1

def load_identities():
    identities = {}
    for L in ['A', 'B', 'C', 'D']:
        # ID file holds a key like "IDA": 126
        id_data   = json.load(open(f'keys1/inventory{L}ID.json'))
        # random file holds "randA": 621
        rand_data = json.load(open(f'keys1/random{L}.json'))
        identities[f'Inventory{L}'] = {
            'ID': int(id_data[f'ID{L}']),
            'rand': int(rand_data[f'rand{L}'])
        }
    return identities

# Derive each node’s secret key harn way like in lec 6 notes etc.. stuff

def derive_secret_keys(pkg, identities):
    SKs = {}
    n = pkg['n']
    d_pkg = pkg['d']
    for node, meta in identities.items():
        Q_i = hash_to_int(f"{meta['ID']}|{meta['rand']}") % n
        SKs[node] = pow(Q_i, d_pkg, n)
    return SKs

# Partial signing, aggregation, verification harn style 

def partial_sign(SK_i, msg_int, n):
    return pow(msg_int, SK_i, n)

def aggregate_signatures(partials, pkg):
    agg = 1
    for S_i in partials.values():
        agg = (agg * S_i) % pkg['n']
    return agg

def verify_aggregate(agg, msg_int, pkg, identities):
    n, e, phi = pkg['n'], pkg['e'], pkg['phi']
    lhs = pow(agg, e, n)
    # compute exponent = (werid e symbol thingy thing like E but with sharp edges like Z) Q_i mod phi
    exp = 0
    for meta in identities.values():
        exp = (exp + hash_to_int(f"{meta['ID']}|{meta['rand']}")) % phi
    rhs = pow(msg_int, exp, n)
    return lhs == rhs

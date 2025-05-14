import os
import json
from hashlib import md5

# RSA helpers from part 1 to do pkg stuff and other stuff
def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(e, phi):
    g, x, _ = egcd(e, phi)
    if g != 1:
        raise ValueError("e and φ(n) are not coprime")
    return x % phi

# PKG key setup
def load_pkg():
    # get the n phi and d for pkg
    fn = os.path.join('keys1', 'pkg.json')
    data = json.load(open(fn))
    p, q, e = int(data['p']), int(data['q']), int(data['e'])
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return {'n': n, 'e': e, 'd': d, 'phi': phi}

# Load identities & random nonces 
def load_identities():
    # get values if id and rand from keys1
    identities = {}
    for L in ['A','B','C','D']:
        id_data   = json.load(open(f'keys1/inventory{L}ID.json'))
        rand_data = json.load(open(f'keys1/random{L}.json'))
        identities[f'Inventory{L}'] = {
            'ID':   int(id_data[f'ID{L}']),
            'rand': int(rand_data[f'rand{L}'])
        }
    return identities

# Derive each node’s secret key (ID^d mod n) 
def derive_secret_keys(pkg, identities):
    SKs = {}
    n, d = pkg['n'], pkg['d']
    for node, meta in identities.items():
        SKs[node] = pow(meta['ID'], d, n)
    return SKs

# Hash message to integer
def hash_to_int(s):
    h = md5(s.encode('utf-8')).hexdigest()
    return int(h, 16)

# Harn multi-signature: signing 
def harn_sign(pkg, identities, SKs, message):
    # USE EACH NODE RAND VALUE
    # COMPUTE T_I = R_I^E MOD N
    # AGGGERATE T
    #COMPUTE HASHTOINT OF MESSAGE
    # do s_i = SK_i x r_i^H mod n
    # agggerate S
    #returen T S t_i and s_i
    n, e = pkg['n'], pkg['e']
    # 1 & 2. prepare t_i
    tis = {}
    for node, meta in identities.items():
        r_i = meta['rand']
        tis[node] = pow(r_i, e, n)
    # 3. aggregate T
    T = 1
    for t in tis.values():
        T = (T * t) % n
    # 4. challenge H
    H = hash_to_int(f"{T}|{message}")
    # 5. compute s_i
    sis = {}
    for node in identities:
        r_i = identities[node]['rand']
        SK  = SKs[node]
        sis[node] = (SK * pow(r_i, H, n)) % n
    # 6. aggregate S
    S = 1
    for s in sis.values():
        S = (S * s) % n
    return T, S, tis, sis

# Harn multi-signature: verification
def harn_verify(pkg, identities, message, T, S):
    # compute S^e mod n and that should be equal to the agggerate of id_i * T^H mod n
    # compute left hand side than right hand side
    n, e = pkg['n'], pkg['e']
    lhs = pow(S, e, n)
    H = hash_to_int(f"{T}|{message}")
    prod_ID = 1
    for meta in identities.values():
        prod_ID = (prod_ID * meta['ID']) % n # this agggggerates the id values i think
    rhs = (prod_ID * pow(T, H, n)) % n

    return lhs == rhs

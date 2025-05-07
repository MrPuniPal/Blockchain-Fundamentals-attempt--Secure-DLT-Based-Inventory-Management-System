import os
import json
import glob

def load_key(inv, key_type='public'):
    """
    Load a key for InventoryX from a flat keys/ directory (no subfolders).
    Expects files like:
      - InventoryAKeys.json    (p, q, e)
      - InventoryAPublic.json  (n, e)
      - InventoryAPrivate.json (n, d)
    
    key_type:
      'public'  -> selects *Public.json
      'private' -> selects *Private.json
      'raw'     -> selects *Keys.json
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    keys_dir = os.path.join(base_dir, 'keys')
    # list all json files matching the inventory prefix
    pattern = os.path.join(keys_dir, f"{inv}*.json")
    candidates = glob.glob(pattern)
    if not candidates:
        raise FileNotFoundError(f"No key files matching '{inv}' in {keys_dir}")
    # Select by filename keyword
    for fn in candidates:
        fname = os.path.basename(fn)
        data = json.load(open(fn))
        if key_type == 'public' and fname.endswith('Public.json'):
            # ensure contains n and e
            if 'n' in data and 'e' in data:
                print(f"[RSAstuff] Loaded PUBLIC key from {fn}")
                return {'n': int(data['n']), 'e': int(data['e'])}
        elif key_type == 'private' and fname.endswith('Private.json'):
            if 'n' in data and 'd' in data:
                print(f"[RSAstuff] Loaded PRIVATE key from {fn}")
                return {'n': int(data['n']), 'd': int(data['d'])}
        elif key_type == 'raw' and fname.endswith('Keys.json'):
            if 'p' in data and 'q' in data and 'e' in data:
                print(f"[RSAstuff] Loaded RAW key from {fn}")
                return {'p': int(data['p']), 'q': int(data['q']), 'e': int(data['e'])}
    raise ValueError(f"No '{key_type}' key file for {inv} among {candidates}")


def sign(message_bytes, priv):
    """Raw RSA sign: s = m^d mod n."""
    m = int.from_bytes(message_bytes, 'big')
    s = pow(m, priv['d'], priv['n'])
    return hex(s)


def verify(message_bytes, sig_hex, pub):
    """Verify RSA signature: check s^e mod n == m."""
    m = int.from_bytes(message_bytes, 'big')
    sig = int(sig_hex, 16)
    return pow(sig, pub['e'], pub['n']) == m

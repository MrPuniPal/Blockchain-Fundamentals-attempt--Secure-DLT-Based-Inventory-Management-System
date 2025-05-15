import os
import json
from flask import Flask, request, jsonify, send_from_directory

from multisignature import (
    load_pkg,
    load_identities,
    derive_secret_keys,
    harn_sign,
    harn_verify,
    modinv,
    hash_to_int
)

# ─── Paths ────────────────────────────────────────────────────────────────────

BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'templatesv2')
DATABASE_DIR = os.path.join(BASE_DIR, 'database2')
KEYS_DIR     = os.path.join(BASE_DIR, 'keys1')

# debug paths
print(f"[DEBUG] BASE_DIR       = {BASE_DIR}")
print(f"[DEBUG] KEYS_DIR       = {KEYS_DIR}")
print(f"[DEBUG] pkg.json exist? = {os.path.exists(os.path.join(KEYS_DIR,'pkg.json'))}")

# ─── Flask setup ──────────────────────────────────────────────────────────────

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
    static_folder=TEMPLATE_DIR,
    static_url_path=''
)

# ─── Load ledgers ─────────────────────────────────────────────────────────────

NODE_NAMES = ['InventoryA','InventoryB','InventoryC','InventoryD']
ledgers    = {}
for node in NODE_NAMES:
    fn = os.path.join(DATABASE_DIR, f"{node}.json")
    try:
        ledgers[node] = json.load(open(fn))
    except FileNotFoundError:
        ledgers[node] = {}

# ─── Harn multi-sig bootstrap ────────────────────────────────────────────────

pkg    = load_pkg()             # {n, e, d, phi}
idents = load_identities()      # {InventoryX: {ID, rand}, …}
SKs    = derive_secret_keys(pkg, idents)

# ─── Officer’s public key (raw RSA) ──────────────────────────────────────────

# ─── Procurement‐Officer key setup ────────────────────────────────────────────
officer_raw = json.load(open(os.path.join(KEYS_DIR, 'officer.json'), 'r'))
p_off       = int(officer_raw['p'])
q_off       = int(officer_raw['q'])
e_off       = int(officer_raw['e'])
n_off       = p_off * q_off
phi_off     = (p_off - 1) * (q_off - 1)
# if you need the officer’s private d:
d_off = modinv(e_off, phi_off)

officer_n, officer_e = n_off, e_off
print(f"[DEBUG] Officer public key: n={officer_n}, e={officer_e}")
# if you plan to decrypt on the officer side, you'll use d_off.


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory(TEMPLATE_DIR, 'index2.html')

@app.route('/api/query', methods=['POST'])
def api_query():
    body    = request.get_json() or {}
    item_id = str(body.get('item_id','')).strip()
    if not item_id:
        return jsonify({'error':'Missing item_id'}), 400

    # 1) each node looks up quantity
    quantities = {}
    for node, db in ledgers.items():
        rec = db.get(item_id)
        if isinstance(rec, dict) and 'qty' in rec:
            quantities[node] = int(rec['qty'])
    if not quantities:
        return jsonify({'error':f'No record for item {item_id}'}), 404

    qty0 = next(iter(quantities.values()))

    # 2) Harn multi-sig on "item|qty"
    message      = f"{item_id}|{qty0}"
    T, S, tis, sis = harn_sign(pkg, idents, SKs, message)
    if not harn_verify(pkg, idents, message, T, S):
        return jsonify({'error':'Multi‐sig verification failed'}), 500
    # compute harn equation
    H = hash_to_int(f"{T}|{message}")
    lhs = pow(S, pkg['e'], pkg['n'])
    prodID = 1
    for meta in idents.values():
        prodID = (prodID * meta['ID']) % pkg['n']
    rhs = (prodID * pow(T, H, pkg['n'])) % pkg['n']
    if lhs != rhs:
        return jsonify({'error': 'Multi sig invalid', 'lhs': str(lhs), 'rhs': str(rhs)}), 500

    # 3) raw RSA encrypt for Officer
    plaintext_bytes = f"{item_id}|{qty0}|{S}".encode('utf-8')
    m_int           = int.from_bytes(plaintext_bytes, 'big')
    c_int           = pow(m_int, officer_e, officer_n)
    encrypted_hex   = hex(c_int)[2:]

    # 4) prepare per-node data
    ris     = { node: idents[node]['rand'] for node in idents }
    SKs_str = { node: str(SK)               for node, SK   in SKs.items() }
    tis_str = { node: str(t)                for node, t    in tis.items() }
    sis_str = { node: str(s)                for node, s    in sis.items() }

    # 5) return everything
    return jsonify({
        'item_id':        item_id,
        'quantity':       qty0,
        'challenge_H': str(H),
        'prodID': str(prodID),
        'lhs': str(lhs),
        'rhs': str(rhs),

        'n':              str(pkg['n']),
        'e':              str(pkg['e']),
        'phi':            str(pkg['phi']),
        'd_pkg':          str(pkg['d']),

        'SKs':            SKs_str,
        'ris':            ris,
        'tis':            tis_str,
        'sis':            sis_str,

        'T':              str(T),
        'aggregated_sig': str(S),

        'encrypted_hex':  encrypted_hex,
        'verified':       True
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002, debug=True)

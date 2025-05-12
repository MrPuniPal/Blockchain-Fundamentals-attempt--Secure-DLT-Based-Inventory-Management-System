import os
import json
from hashlib import sha256
from collections import OrderedDict
from flask import Flask, request, jsonify, send_from_directory
from RSAstuff import get_keys, sign, verify

# Paths
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'templates')
DATABASE_DIR = os.path.join(BASE_DIR, 'Database')

# Create the Flask app, serving index.html from templates/ at '/'
app = Flask(
    __name__,
    static_folder=TEMPLATE_DIR,
    static_url_path=''
)

@app.route('/')
def index():
    # Return the static HTML form
    return send_from_directory(TEMPLATE_DIR, 'index.html')

@app.route('/api/record', methods=['POST'])
def record():
    # 1) Parse incoming JSON payload
    data = request.get_json()
    inv  = data['inventory']  # e.g. "InventoryA"

    # 2) Build an ordered record: item_id, qty, price, location
    order = OrderedDict([
        ('item_id',  data['item_id']),
        ('qty',      data['qty']),
        ('price',    data['price']),
        ('location', inv)
    ])
    # Serialize with no extra whitespace, preserving key order
    rec_str = json.dumps(order, separators=(',', ':'))

    # 3) Persist to ledger file
    os.makedirs(DATABASE_DIR, exist_ok=True)
    ledger_file = os.path.join(DATABASE_DIR, f"{inv}_ledger.txt")
    with open(ledger_file, 'a') as f:
        f.write(rec_str + '\n')

    # 4) Compute SHA-256 hash of that exact record string
    digest = sha256(rec_str.encode('utf-8')).hexdigest()
    digest_bytes = bytes.fromhex(digest)

    # 5) Derive RSA keys, sign the hash, verify the signature
    pub, priv = get_keys(inv)               # pub = (n,e), priv = (n,d)
    signature = sign(digest_bytes, priv)
    verified  = verify(digest_bytes, signature, pub)

    # 6) Build and return JSON response
    response = {
        **order,       # expands to the four fields in order
        'hash':      digest,
        'signature': signature,
        'verified':  verified
    }
    return jsonify(response)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port, debug=True)

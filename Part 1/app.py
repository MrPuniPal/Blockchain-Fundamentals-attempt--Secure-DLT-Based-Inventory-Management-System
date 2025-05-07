# app.py
import os, json
from hashlib import sha256
from flask import Flask, request, jsonify, render_template
from RSAstuff import load_key, sign, verify

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/record', methods=['POST'])
def record():
    data       = request.get_json()
    inv        = data['inventory']                     # e.g. "InventoryA"
    record_str = json.dumps(data, sort_keys=True)

    # ensure Database/ exists and build full path
    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_dir   = os.path.join(base_dir, 'Database')
    os.makedirs(db_dir, exist_ok=True)
    db_path  = os.path.join(db_dir, f'{inv}_ledger.txt')

    # debug
    print("Writing to:", db_path)
    print("Record is:", record_str)

    # persist
    with open(db_path, 'a') as f:
        f.write(record_str + '\n')

    # hash, sign, verify
    record_hash = sha256(record_str.encode()).hexdigest()
    priv        = load_key(inv, 'private')
    signature   = sign(bytes.fromhex(record_hash), priv)
    pub         = load_key(inv, 'public')
    verified    = verify(bytes.fromhex(record_hash), signature, pub)

    return jsonify({
        'record':    record_str,
        'hash':      record_hash,
        'signature': signature,
        'verified':  verified
    })

if __name__ == '__main__':
    app.run(debug=True)

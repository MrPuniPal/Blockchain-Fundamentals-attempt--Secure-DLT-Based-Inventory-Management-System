import os
import json
from hashlib import sha256
from flask import Flask, request, jsonify, render_template
from RSAstuff import load_key, sign, verify

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/record', methods=['POST'])
def record():
    data = request.get_json()
    inv = data['inventory']
    record_str = json.dumps(data, sort_keys=True)

    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_dir = os.path.join(base_dir, 'Database')
    os.makedirs(db_dir, exist_ok=True)
    db_path = os.path.join(db_dir, f'{inv}_ledger.txt')

    print(f"[app] Writing to: {db_path}")
    print(f"[app] Record is: {record_str}")

    with open(db_path, 'a') as f:
        f.write(record_str + '\n')

    record_hash = sha256(record_str.encode()).hexdigest()
    priv = load_key(inv, 'private')
    signature = sign(bytes.fromhex(record_hash), priv)
    pub = load_key(inv, 'public')
    verified = verify(bytes.fromhex(record_hash), signature, pub)

    print(f"[app] Record hash: {record_hash}")
    print(f"[app] Signature: {signature}")
    print(f"[app] Verified: {verified}")

    return jsonify({
        'record': record_str,
        'hash': record_hash,
        'signature': signature,
        'verified': verified
    })

if __name__ == '__main__':
    # listen on all interfaces, use PORT env var or default to 5001
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port, debug=True)

import os
import json
from hashlib import sha256
from flask import Flask, request, jsonify, send_from_directory
from RSAstuff import get_keys, sign, verify

# Paths
BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR  = os.path.join(BASE_DIR, 'templates')
DATABASE_DIR  = os.path.join(BASE_DIR, 'Database')

# Create the Flask app, pointing static_folder at templates/
app = Flask(
    __name__,
    static_folder=TEMPLATE_DIR,
    static_url_path=''   # serve index.html at '/'
)

# Serve index.html directly
@app.route('/')
def index():
    return send_from_directory(TEMPLATE_DIR, 'index.html')

# API endpoint
@app.route('/api/record', methods=['POST'])
def record():
    # 1) Parse payload
    data = request.get_json()
    inv  = data['inventory']               # e.g. "InventoryA"
    rec  = json.dumps(data, sort_keys=True)

    # 2) Persist to ledger
    os.makedirs(DATABASE_DIR, exist_ok=True)
    ledger_file = os.path.join(DATABASE_DIR, f"{inv}_ledger.txt")
    with open(ledger_file, 'a') as f:
        f.write(rec + '\n')

    # 3) Hash
    digest   = sha256(rec.encode('utf-8')).hexdigest()
    digest_b = bytes.fromhex(digest)

    # 4) Load keys, sign, verify
    pub, priv = get_keys(inv)  # returns (n,e), (n,d)
    signature = sign(digest_b, priv)
    verified  = verify(digest_b, signature, pub)

    # 5) Return JSON
    return jsonify({
        'record':    rec,
        'hash':      digest,
        'signature': signature,
        'verified':  verified
    })

if __name__ == '__main__':
    # Listen on all interfaces, default port 5001
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port, debug=True)

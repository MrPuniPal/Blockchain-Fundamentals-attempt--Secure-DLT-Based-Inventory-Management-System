import os
import json
from hashlib import md5
from flask import Flask, request, jsonify, send_from_directory
from RSAstuff import get_keys, modinv

# Paths
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'templates')
DATABASE_DIR = os.path.join(BASE_DIR, 'Database')

app = Flask(
    __name__,
    static_folder=TEMPLATE_DIR,
    static_url_path=''
)

@app.route('/')
def index():
    return send_from_directory(TEMPLATE_DIR, 'index.html')

@app.route('/api/record', methods=['POST'])
def record():
    data       = request.get_json()
    inv_full   = data['inventory']        # e.g. "InventoryA"
    inv_letter = inv_full[-1]             # e.g. "A"

    # Load raw RSA parameters
    key_file   = os.path.join(BASE_DIR, 'keys', f"{inv_full}Key.json")
    raw        = json.load(open(key_file))
    p          = int(raw['p'])
    q          = int(raw['q'])
    e          = int(raw['e'])
    n          = p * q
    phi        = (p - 1) * (q - 1)
    d          = modinv(e, phi)

    # Build raw record string: item_id + qty + price + inventory letter
    rec_str    = f"{data['item_id']}{data['qty']}{data['price']}{inv_letter}"

    # Persist raw record
    os.makedirs(DATABASE_DIR, exist_ok=True)
    ledger_path= os.path.join(DATABASE_DIR, f"{inv_full}_ledger.txt")
    with open(ledger_path, 'a') as f:
        f.write(rec_str + '\n')

    # MD5 hash and decimal conversion
    digest_hex   = md5(rec_str.encode('utf-8')).hexdigest()
    digest_dec   = str(int(digest_hex, 16))
    digest_bytes = bytes.fromhex(digest_hex)

    # RSA signature: m^d mod n
    m_int       = int.from_bytes(digest_bytes, 'big')
    sig_int     = pow(m_int, d, n)
    sig_dec     = str(sig_int)
    #verified    = (pow(sig_int, e, n) == m_int)
    equation    = f"{m_int}^{d} mod {n} = {sig_int}"

    #RSA verfication sig^e mod n
    verficationINT = pow(sig_int, e, n)
    verficationDEC = str(verficationINT)
    verified = (verficationINT == m_int)
    equationVER = f"{sig_int}^{e} mod {n} = {verficationINT}"



    # Return numeric fields as strings to avoid scientific notation
    response = {
        'raw_record':    rec_str,
        'hash':          digest_dec,
        'signature':     sig_dec,
        'equation':      equation,
        'verified':      verficationDEC,
        'p':             str(p),
        'q':             str(q),
        'e':             str(e),
        'n':             str(n),
        'phi':           str(phi),
        'd':             str(d),
        'public_key':    { 'n': str(n), 'e': str(e) },
        'private_key':   { 'n': str(n), 'd': str(d) }
    }
    return jsonify(response)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port, debug=True)

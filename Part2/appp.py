import os
import json
from hashlib import md5
from flask import Flask, request, jsonify, send_from_directory
from multisignature import egcd, load_pkg, load_identities, derive_secret_keys, hash_to_int, harn_sign, harn_verify, modinv

# Paths from the folder
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'templatesv2')
DATABASE_DIR = os.path.join(BASE_DIR, 'database2')

# Initialize Flask to connect using static url for website access
app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
    static_folder=TEMPLATE_DIR,
    static_url_path=''
)

# Authority nodes for PoA consensus, the nodes that can verify, defining the authorties 
#AUTH_NODES = ['InventoryA', 'InventoryB', 'InventoryC', 'InventoryD']

@app.route('/')
def index():
    return send_from_directory(TEMPLATE_DIR, 'index2.html') # connecting html

@app.route('/api/record', methods=['POST'])
def record():
    data = request.get_json()
    inv_full = data['inventory'] # output InventoryA for example
    inv_letter = inv_full[-1] #outputs A for thing as per tutor instruction
    # posting information to html

    # Loading signer's RSA params also for outputing ont html
    pkgkey_file = os.path.join(BASE_DIR, 'keys1', f"{inv_full}pkg.json")
    raw = json.load(open(pkgkey_file))
    p = int(raw['p'])
    q = int(raw['q'])
    e = int(raw['e'])
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)

    # Build raw record string in formatt so tutor can run code
    rec_str = f"{data['item_id']}{data['qty']}{data['price']}{inv_letter}"

    # Compute MD5 hash and do it in int 
    digest_hex = md5(rec_str.encode('utf-8')).hexdigest()
    m_int = int(digest_hex, 16)
    m_dec = str(int(digest_hex, 16))

    # Signature s = m^d mod n
    sig_int = pow(m_int, d, n) # need to use int when calculating getting type error if i use dec
    equationSIG = f"{m_int}^{d} mod {n} = {sig_int}"

    # PoA consensus: simulate each authority verifying with A's public key so that new record can be added to database, node verifies the inv thats called to see if its valid
    pub_signer, _ = get_keys(inv_full) # gets public key of the inv siging so in this case in example its A
    verifiers = [node for node in AUTH_NODES if pow(sig_int, pub_signer[1], pub_signer[0]) == m_int] # each node checks sigs A and sees if they can get the m back if they do success
    threshold = len(AUTH_NODES)//2 + 1 # so counts how many people can verify halfs it and than pluses one so it mre than half so if it is than new record can be added
    consensus_ok = len(verifiers) >= threshold # essential what i said above just combained both comments up there

    # If quorum not reached, reject, quorum is the amount of verfiers that verify the thing
    if not consensus_ok: # if it doesn't meet more than half than new record doesn't get added to database and on the front end this message will be outputted
        return jsonify({'error':'Quorum not reached', 'verifiers':verifiers, 'consensus_ok':False}), 400

    # Persist approved record, if the consenus is valid add new record to dataase
    os.makedirs(DATABASE_DIR, exist_ok=True)
    ledger_file = os.path.join(DATABASE_DIR, f"{inv_full}_ledger.txt")
    with open(ledger_file, 'a') as f:
        f.write(rec_str + '\n') # so after the consensus PoA does work and is tru this part just adds the record in its respected database place

    
    ver_int  = pow(sig_int, e, n)
    equationVER = f"{sig_int}^{e} mod {n} = {ver_int}" #verification formula and values

    # Build response, this is here so in the html code we can call 
    response = {
        'raw_record': rec_str,
        'md5_hash': digest_hex,
        'md5_dec': m_dec,
        'signature_eq': equationSIG,
        'signature_dec': str(sig_int),
        'ver_dec': str(ver_int),
        'ver_eq': equationVER,
        'verifiers': verifiers,
        'consensus_ok': True,
        'p': str(p),
        'q': str(q),
        'e': str(e),
        'n': str(n),
        'phi': str(phi),
        'd': str(d),
        'public_key': {'n':str(n),'e':str(e)},
        'private_key': {'d':str(d), 'n':str(n)}
    }
    return jsonify(response)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port, debug=True) # stuff to allow the html stuff to work and connect, i beleive.

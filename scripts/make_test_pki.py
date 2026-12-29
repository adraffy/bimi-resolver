"""Build test/fixtures/synthetic: a made-up Mark Certificate chain plus CRL variants that real CAs
don't offer on demand (revoked leaf, revoked intermediate, odd scopes). Needs OpenSSL >= 3.4.
Private keys live in a temp dir and are thrown away, so every run replaces the whole set.

    python3 scripts/make_test_pki.py test/fixtures/synthetic
"""
import base64, gzip, hashlib, os, subprocess, sys, tempfile

OUT = os.path.abspath(sys.argv[1])
os.makedirs(OUT, exist_ok=True)
T = tempfile.TemporaryDirectory()
START, END = '20261201000000Z', '20271201000000Z'
CRL_START, CRL_END = '20261228000000Z', '20270104000000Z'
CRL_URL = 'http://crl.test/int.crl'
SVG = b'<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 1 1"><title>Test</title><rect width="1" height="1"/></svg>'

def run(*a):
    subprocess.run(['openssl', *a], cwd=T.name, check=True, capture_output=True)

def write(name, text):
    with open(os.path.join(T.name, name), 'w') as f: f.write(text)

def tlv(tag, *parts):
    c = b''.join(parts)
    n = len(c)
    ln = bytes([n]) if n < 128 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, 'big'))
    return bytes([tag]) + ln + c

uri = b'data:image/svg+xml;base64,' + base64.b64encode(gzip.compress(SVG, mtime=0))
sha1 = tlv(0x30, tlv(0x30, bytes.fromhex('06052b0e03021a0500')), tlv(0x04, hashlib.sha1(SVG).digest()))
details = tlv(0x30, tlv(0x16, b'image/svg+xml'), tlv(0x30, sha1), tlv(0x30, tlv(0x16, uri)))
logotype = tlv(0x30, tlv(0xa2, tlv(0xa0, tlv(0x30, tlv(0x30, details)))))

write('pki.cnf', f'''
oid_section = oids
[oids]
markType = 1.3.6.1.4.1.53087.1.13
tmCountry = 1.3.6.1.4.1.53087.1.3
tmId = 1.3.6.1.4.1.53087.1.4
[req]
prompt = no
string_mask = utf8only
[root_dn]
O = Synthetic Test CA
CN = Synthetic Test Root
[int_dn]
O = Synthetic Test CA
CN = Synthetic Test Intermediate
[leaf_dn]
C = US
O = Synthetic Test Brand
CN = Synthetic Test Brand
markType = Registered Mark
tmCountry = US
tmId = 0000000
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[leaf_ext]
basicConstraints = CA:FALSE
subjectAltName = DNS:brand.test
extendedKeyUsage = 1.3.6.1.5.5.7.3.31
crlDistributionPoints = URI:{CRL_URL}
1.3.6.1.5.5.7.1.12 = DER:{logotype.hex()}
[ca]
default_ca = db
[db]
database = index.txt
crlnumber = crlnumber
default_md = sha256
[crl_plain]
[crl_idp]
issuingDistributionPoint = critical,@idp
[idp]
fullname = URI:{CRL_URL}
[crl_idp_other]
issuingDistributionPoint = critical,@idp_other
[idp_other]
fullname = URI:http://crl.test/other-partition.crl
[crl_idp_reasons]
issuingDistributionPoint = critical,@idp_reasons
[idp_reasons]
fullname = URI:{CRL_URL}
onlysomereasons = keyCompromise
[crl_delta]
2.5.29.27 = critical,DER:020101
''')

def cert(name, serial, ext, issuer):
    write(f'{name}.cnf', open(os.path.join(T.name, 'pki.cnf')).read().replace('[req]\n', f'[req]\ndistinguished_name = {name}_dn\n'))
    run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-config', f'{name}.cnf', '-keyout', f'{name}.key', '-out', f'{name}.csr')
    sign = ['-signkey', f'{name}.key'] if issuer is None else ['-CA', f'{issuer}.pem', '-CAkey', f'{issuer}.key']
    run('x509', '-req', '-in', f'{name}.csr', *sign, '-set_serial', serial, '-sha256', '-not_before', START,
        '-not_after', END, '-extfile', 'pki.cnf', '-extensions', ext, '-out', f'{name}.pem')
    run('x509', '-in', f'{name}.pem', '-outform', 'DER', '-out', os.path.join(OUT, f'{name}.der'))

def crl(name, issuer, revoked, ext):
    write('index.txt', ''.join(f'R\t{END[2:]}\t261215000000Z,superseded\t{s}\tunknown\t/CN=x\n' for s in revoked))
    write('crlnumber', '01\n')
    run('ca', '-gencrl', '-config', 'pki.cnf', '-cert', f'{issuer}.pem', '-keyfile', f'{issuer}.key', '-crlexts', ext,
        '-crl_lastupdate', CRL_START, '-crl_nextupdate', CRL_END, '-out', 'x.pem')
    run('crl', '-in', 'x.pem', '-outform', 'DER', '-out', os.path.join(OUT, f'{name}.crl'))

# the leaf serial has its top bit set, so its DER INTEGER carries a leading zero
LEAF, INT, OTHER = 'F00000000000000000000000000000AA', '1002', ['0A', 'F00000000000000000000000000000AB', '7F01']
cert('root', '0x1001', 'ca_ext', None)
cert('int', '0x' + INT, 'ca_ext', 'root')
cert('leaf', '0x' + LEAF, 'leaf_ext', 'int')
crl('root-ok', 'root', [], 'crl_plain')
crl('root-revokes-int', 'root', [INT], 'crl_plain')
crl('int-ok', 'int', OTHER, 'crl_plain')
crl('int-empty', 'int', [], 'crl_plain')
crl('int-revokes-leaf', 'int', [OTHER[0], OTHER[1], LEAF], 'crl_plain')
crl('int-idp', 'int', OTHER, 'crl_idp')
crl('int-idp-other', 'int', OTHER, 'crl_idp_other')
crl('int-idp-reasons', 'int', OTHER, 'crl_idp_reasons')
crl('int-delta', 'int', OTHER, 'crl_delta')
with open(os.path.join(OUT, 'logo.svg'), 'wb') as f: f.write(SVG)

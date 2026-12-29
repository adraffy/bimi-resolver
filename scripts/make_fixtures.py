"""Split BIMI PEM chains into DER fixtures: <out>/<domain>/{leaf,int}.der, logo.svg, roots/<name>.der"""
import sys, os, re, base64, gzip, subprocess

def ders(pem):
    return [base64.b64decode(b) for b in re.findall(rb'-----BEGIN CERTIFICATE-----(.+?)-----END', pem, re.S)]

def field(der, which):
    return subprocess.run(['openssl', 'x509', '-inform', 'DER', '-noout', which], input=der, capture_output=True).stdout.strip()

def tlv(d, i):
    n = d[i + 1]; h = 2
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(d[i + 2:i + 2 + k], 'big'); h += k
    return i + h, i + h + n

def logo(der):
    i = der.find(b'data:image/svg+xml;base64,')
    j = der.rfind(b'\x16', 0, i)
    while True:  # find the IA5String header that ends exactly at i
        s, e = tlv(der, j)
        if s == i: break
        j = der.rfind(b'\x16', 0, j)
    raw = base64.b64decode(der[s:e].split(b',', 1)[1])
    return gzip.decompress(raw) if raw[:2] == b'\x1f\x8b' else raw

src, out = sys.argv[1], sys.argv[2]
for f in sorted(os.listdir(src)):
    domain = f[:-4]
    certs = ders(open(os.path.join(src, f), 'rb').read())
    os.makedirs(f'{out}/{domain}', exist_ok=True)
    k = 0
    for c in certs:
        if field(c, '-subject') == field(c, '-issuer').replace(b'issuer', b'subject'):
            cn = re.sub(rb'[^A-Za-z0-9]+', b'_', field(c, '-subject').split(b'CN = ')[-1]).decode().strip('_')
            open(f'{out}/roots/{cn}.der', 'wb').write(c)
        elif k == 0:
            open(f'{out}/{domain}/leaf.der', 'wb').write(c); k = 1
        else:
            open(f'{out}/{domain}/int{k}.der', 'wb').write(c); k += 1
    open(f'{out}/{domain}/logo.svg', 'wb').write(logo(certs[0]))

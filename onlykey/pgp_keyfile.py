"""pgp_keyfile.py - read OpenPGP private key files in Python, without Node.js.

pgp_bridge uses this when Node.js is not installed (or ONLYKEY_PGP_PARSER=python).
parse() returns the same dictionaries as the OpenPGP.js bridge.

It reads three kinds of key file:
  composite  v6, no passphrase: ML-DSA-65+Ed25519 primary key and one
             ML-KEM-768+X25519 subkey
  RSA        v4 RSA primary key and subkeys, passphrase optional
  ECC        v4 Ed25519 (EdDSA) and X25519 (ECDH) primary key and subkeys,
             passphrase optional (gpg --armor --export-secret-keys)
Every secret is checked against its public key before it is returned. Other
key files raise Unsupported; the OpenPGP.js bridge reads more kinds.

Adapted from ok-loadkey.py, a script contributed by an OnlyKey user.
"""
import base64
import hashlib
import time

RSA, ECDH, EDDSA, MLDSA65_ED25519, MLKEM768_X25519 = 1, 18, 22, 30, 35   # OpenPGP algorithms
CURVES = {EDDSA: bytes.fromhex('2b06010401da470f01'),               # Ed25519
          ECDH: bytes.fromhex('2b060104019755010501')}              # X25519
CURVE_NUMBER = {EDDSA: 1, ECDH: 4}                                  # as the bridge reports them
PQC_SIZES = {MLDSA65_ED25519: (32 + 1952, 32 + 32),                 # public, secret length
             MLKEM768_X25519: (32 + 1184, 32 + 64)}
AES_KEY = {7: 16, 8: 24, 9: 32}
HASHES = {2: 'sha1', 8: 'sha256', 9: 'sha384', 10: 'sha512', 11: 'sha224'}
CAN_SIGN = (RSA, EDDSA)
CAN_ENCRYPT = (RSA, ECDH)
FLAG_SIGN, FLAG_ENCRYPT = 0x02, 0x04 | 0x08


class Unsupported(ValueError):
    """A key file this reader does not handle (the OpenPGP.js bridge may)."""


def need(ok, message, kind=ValueError):
    if not ok:
        raise kind(message)


# --- reading the key file ---

def dearmor(data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    if not data.lstrip().startswith(b'-----BEGIN'):
        return data
    lines = [x.strip() for x in data.decode('ascii', 'replace').strip().splitlines()]
    need(lines[0] == '-----BEGIN PGP PRIVATE KEY BLOCK-----', 'not a PGP private key file')
    need('' in lines and '-----END PGP PRIVATE KEY BLOCK-----' in lines, 'damaged key file')
    body = lines[lines.index('') + 1:lines.index('-----END PGP PRIVATE KEY BLOCK-----')]
    try:
        return base64.b64decode(''.join(x for x in body if not x.startswith('=')), validate=True)
    except ValueError:
        raise ValueError('damaged key file')


def packets(data):
    """Yield (tag, body), for old- and new-format packets."""
    i = 0
    while i < len(data):
        head, i = data[i], i + 1
        need(head & 0x80, 'damaged packet')
        if head & 0x40:
            need(i < len(data), 'key file is cut short')
            tag, n, i = head & 0x3F, data[i], i + 1
            need(n < 224 or n == 255, 'partial-length packets are not supported', Unsupported)
            if n == 255:
                n, i = int.from_bytes(data[i:i + 4], 'big'), i + 4
            elif n >= 192:
                need(i < len(data), 'key file is cut short')
                n, i = ((n - 192) << 8) + data[i] + 192, i + 1
        else:
            need(head & 3 != 3, 'indeterminate-length packets are not supported', Unsupported)
            tag, size = (head >> 2) & 0xF, 1 << (head & 3)
            n, i = int.from_bytes(data[i:i + size], 'big'), i + size
        need(i + n <= len(data), 'key file is cut short')
        yield tag, data[i:i + n]
        i += n


def subpackets(area):
    """Yield (type, data) from a signature's subpacket area."""
    i = 0
    while i < len(area):
        n, i = area[i], i + 1
        if n == 255:
            n, i = int.from_bytes(area[i:i + 4], 'big'), i + 4
        elif n >= 192:
            need(i < len(area), 'damaged signature')
            n, i = ((n - 192) << 8) + area[i] + 192, i + 1
        need(n >= 1 and i + n <= len(area), 'damaged signature')
        yield area[i] & 0x7F, area[i + 1:i + n]
        i += n


def signature(body):
    """The parts of a signature packet that say what a key may be used for."""
    if len(body) < 6 or body[0] not in (4, 5, 6):
        return None
    size = 2 if body[0] == 4 else 4
    n = int.from_bytes(body[4:4 + size], 'big')
    hashed = body[4 + size:4 + size + n]
    need(len(hashed) == n, 'damaged signature')
    sig = {'type': body[1], 'created': 0, 'flags': None, 'expires': 0}
    for kind, data in subpackets(hashed):
        if kind == 2 and len(data) == 4:
            sig['created'] = int.from_bytes(data, 'big')
        elif kind == 9 and len(data) == 4:
            sig['expires'] = int.from_bytes(data, 'big')
        elif kind == 27 and data:
            sig['flags'] = data[0]
    return sig


def read_packets(data):
    """Return (primary, subkeys): each {'body', 'sigs'} in file order."""
    primary, subkeys, current = None, [], None
    for tag, body in packets(dearmor(data)):
        if tag in (5, 7):
            need(len(body) > 6, 'damaged key packet')
            current = {'body': body, 'sigs': []}
            if tag == 5:
                need(primary is None, 'more than one key in the file', Unsupported)
                primary = current
            else:
                need(primary is not None, 'subkey before the primary key')
                subkeys.append(current)
        elif tag == 2 and current is not None:
            sig = signature(body)
            if sig:
                current['sigs'].append(sig)
        elif tag in (6, 14):
            raise ValueError('this is a public key file; a private key file is needed')
    need(primary is not None, 'no private key in the file')
    return primary, subkeys


def mark_uses(primary, subkeys, now=None):
    """Set 'sign' / 'encrypt' on the one key OpenPGP.js would use for each.

    The newest usable subkey with the right key flag, otherwise the primary
    key. A key without flags may do whatever its algorithm can. Revoked and
    expired keys are passed over. Signatures are read, not verified.
    """
    now = time.time() if now is None else now

    def state(key, kinds, revocation):
        created = int.from_bytes(key['body'][1:5], 'big')
        sigs = [s for s in key['sigs'] if s['type'] in kinds]
        latest = max(sigs, key=lambda s: s['created']) if sigs else None
        usable = not any(s['type'] == revocation for s in key['sigs'])
        if latest and latest['expires'] and created + latest['expires'] < now:
            usable = False
        return created, (latest['flags'] if latest else None), usable

    def can(key, flags, algorithms, bit):
        return key['body'][5] in algorithms and (flags is None or flags & bit)

    for key in [primary] + subkeys:
        key['sign'] = key['encrypt'] = False
    _, primary_flags, primary_usable = state(primary, (0x10, 0x11, 0x12, 0x13, 0x1F), 0x20)
    if not primary_usable:
        return
    ranked = []
    for order, key in enumerate(subkeys):
        created, flags, usable = state(key, (0x18,), 0x28)
        if usable:
            ranked.append((-created, order, key, flags))
    ranked.sort(key=lambda r: r[:2])
    for use, algorithms, bit in (('sign', CAN_SIGN, FLAG_SIGN), ('encrypt', CAN_ENCRYPT, FLAG_ENCRYPT)):
        for _, _, key, flags in ranked:
            if can(key, flags, algorithms, bit):
                key[use] = True
                break
        else:
            if can(primary, primary_flags, algorithms, bit):
                primary[use] = True


# --- composite keys ---

def split_composite(body):
    pub_len, sec_len = PQC_SIZES[body[5]]
    need(int.from_bytes(body[6:10], 'big') == pub_len, 'unexpected public key length')
    public, rest = body[10:10 + pub_len], body[10 + pub_len:]
    need(len(rest) >= 1, 'key file is cut short')
    need(rest[0] == 0, 'composite key file has a passphrase: remove it first (offline)', Unsupported)
    need(len(rest) == 1 + sec_len, 'unexpected secret key length')
    return public, rest[1:]


def read_composite(primary, subkey):
    from nacl.bindings import crypto_scalarmult_base
    from nacl.signing import SigningKey

    sign_pub, sign_sec = split_composite(primary)
    enc_pub, enc_sec = split_composite(subkey)
    need(bytes(SigningKey(sign_sec[:32]).verify_key) == sign_pub[:32]
         and crypto_scalarmult_base(enc_sec[:32]) == enc_pub[:32],
         'secret key does not match the public key')
    try:
        from kyber_py.ml_kem import ML_KEM_768
    except ImportError:                 # only installed with onlykey[age]
        ML_KEM_768 = None
    if ML_KEM_768 is not None:
        need(ML_KEM_768.key_derive(enc_sec[32:])[0] == enc_pub[32:],
             'secret key does not match the public key')
    return sign_sec + enc_sec


# --- RSA and ECC keys ---

def mpis(data, count):
    """Read `count` multi-precision integers; return them and the bytes left over."""
    out = []
    for _ in range(count):
        need(len(data) >= 2, 'damaged key numbers')
        size = (int.from_bytes(data[:2], 'big') + 7) // 8
        need(len(data) >= 2 + size, 'damaged key numbers')
        out.append(int.from_bytes(data[2:2 + size], 'big'))
        data = data[2 + size:]
    return out, data


def unlock(rest, passphrase):
    """Return the plain secret numbers from the part after the public key."""
    need(len(rest) >= 3, 'key file is cut short')
    if rest[0] == 0:
        need((sum(rest[1:-2]) & 0xFFFF).to_bytes(2, 'big') == rest[-2:], 'secret key checksum is wrong')
        return rest[1:-2]
    need(len(rest) > 29 and rest[0] == 254 and rest[1] in AES_KEY and rest[2] == 3 and rest[3] in HASHES,
         "unsupported key protection (gpg's default AES passphrase format is read)", Unsupported)
    need(passphrase, 'key is encrypted; passphrase required')
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.modes import CFB

    salt, coded, iv, body = rest[4:12], rest[12], rest[13:29], rest[29:]
    block = salt + passphrase.encode('utf-8')
    count = max((16 + (coded & 15)) << ((coded >> 4) + 6), len(block))
    stream = (block * (count // len(block) + 1))[:count]
    key, zeros, want = b'', 0, AES_KEY[rest[1]]
    while len(key) < want:
        key += hashlib.new(HASHES[rest[3]], b'\0' * zeros + stream).digest()
        zeros += 1
    dec = Cipher(algorithms.AES(key[:want]), CFB(iv)).decryptor()
    plain = dec.update(body) + dec.finalize()
    need(len(plain) > 20 and hashlib.sha1(plain[:-20]).digest() == plain[-20:],
         'wrong passphrase, or a damaged key file')
    return plain[:-20]


def read_rsa(body, passphrase):
    (n, e), rest = mpis(body[6:], 2)
    (d, p, q, _), left = mpis(unlock(rest, passphrase), 4)
    need(not left and p > 1 and q > 1 and p * q == n
         and (d * e - 1) % (p - 1) == 0 and (d * e - 1) % (q - 1) == 0,
         'secret key does not match the public key')

    def raw(number):
        return number.to_bytes((number.bit_length() + 7) // 8, 'big')
    return {'kind': 'rsa', 'p': raw(p).hex(), 'q': raw(q).hex()}


def read_ecc(body, passphrase):
    from nacl.bindings import crypto_scalarmult_base
    from nacl.signing import SigningKey

    algorithm, oid, rest = body[5], body[7:7 + body[6]], body[7 + body[6]:]
    need(oid == CURVES[algorithm], 'only Ed25519 (signing) and X25519 (decryption) ECC keys are read',
         Unsupported)
    (point,), rest = mpis(rest, 1)
    if algorithm == ECDH:
        need(len(rest) >= 1, 'key file is cut short')
        rest = rest[1 + rest[0]:]                   # skip the key-derivation settings
    (number,), left = mpis(unlock(rest, passphrase), 1)
    need(number.bit_length() <= 256, 'damaged key numbers')
    secret = number.to_bytes(32, 'big')
    public = bytes(SigningKey(secret).verify_key) if algorithm == EDDSA \
        else crypto_scalarmult_base(secret[::-1])
    need(not left and point == int.from_bytes(b'\x40' + public, 'big'),
         'secret key does not match the public key')
    return {'kind': 'ecc', 's': secret.hex(), 'curve': CURVE_NUMBER[algorithm]}


def parse(data, passphrase=None, now=None):
    """Parse a PGP private key file (bytes or str); return the bridge dictionary."""
    primary, subkeys = read_packets(data)
    everyone = [primary] + subkeys
    kinds = [(k['body'][0], k['body'][5]) for k in everyone]
    if kinds[0] == (6, MLDSA65_ED25519):
        need(kinds == [(6, MLDSA65_ED25519), (6, MLKEM768_X25519)],
             'a composite key needs one ML-DSA-65+Ed25519 primary key and one ML-KEM-768+X25519 subkey',
             Unsupported)
        return {'type': 'pqc-composite', 'blob': read_composite(primary['body'], subkeys[0]['body']).hex()}
    if all(kind == (4, RSA) for kind in kinds):
        kind, read = 'rsa', read_rsa
    elif all(kind in ((4, EDDSA), (4, ECDH)) for kind in kinds):
        kind, read = 'ecc', read_ecc
    else:
        raise Unsupported('not a composite, RSA or Ed25519/X25519 key file: found '
                          + ', '.join('v%d algorithm %d' % k for k in kinds))
    mark_uses(primary, subkeys, now)
    keys = []
    for i, key in enumerate(everyone):
        out = {'name': 'Primary Key' if i == 0 else 'Subkey'}
        out.update(read(key['body'], passphrase))
        out.update(sign=key['sign'], encrypt=key['encrypt'])
        keys.append(out)
    return {'type': kind, 'keys': keys}

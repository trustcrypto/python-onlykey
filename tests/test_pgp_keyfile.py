"""The Python key-file reader gives what the OpenPGP.js bridge gives."""
import json
import os
import shutil
import subprocess

import pytest

from onlykey import pgp_bridge, pgp_keyfile

BRIDGE_DIR = os.path.join(os.path.dirname(pgp_bridge.__file__), 'openpgp_bridge')
needs_node = pytest.mark.skipif(not shutil.which('node'), reason='Node.js not installed')
needs_gpg = pytest.mark.skipif(not shutil.which('gpg'), reason='gpg not installed')
PASSPHRASE = 'correct horse battery staple'


def _generate(tmp_path, options):
    """Make a throwaway key with the bundled OpenPGP.js."""
    script = (
        "const fs=require('fs');const p=process.argv[1];"
        "let m=null;try{m=require(p)}catch(e){}"
        "const o=(m&&m.generateKey)?m:new Function(fs.readFileSync(p,'utf8')+'\\n;return openpgp;')();"
        "const a=JSON.parse(process.argv[2]);const c=a.config;delete a.config;"
        "o.generateKey(Object.assign({userIDs:[{name:'t',email:'t@example.com'}],format:'armored'},"
        "a,c?{config:c}:{})).then(k=>process.stdout.write(k.privateKey));")
    out = subprocess.run(['node', '-e', script, os.path.join(BRIDGE_DIR, 'openpgp.js'), json.dumps(options)],
                         capture_output=True, text=True, timeout=180)
    assert out.returncode == 0, out.stderr
    path = tmp_path / 'key.asc'
    path.write_text(out.stdout)
    return str(path)


def _both(path, passphrase=None, monkeypatch=None):
    monkeypatch.setenv('ONLYKEY_PGP_PARSER', 'node')
    node = pgp_bridge.parse_key_file(path, passphrase)
    monkeypatch.setenv('ONLYKEY_PGP_PARSER', 'python')
    python = pgp_bridge.parse_key_file(path, passphrase)
    return node, python


@needs_node
@pytest.mark.parametrize('options,passphrase', [
    ({'type': 'rsa', 'rsaBits': 2048}, None),
    ({'type': 'rsa', 'rsaBits': 2048, 'passphrase': PASSPHRASE}, PASSPHRASE),
    ({'type': 'ecc', 'curve': 'ed25519Legacy'}, None),
    ({'type': 'ecc', 'curve': 'ed25519Legacy', 'passphrase': PASSPHRASE}, PASSPHRASE),
    ({'type': 'ecc', 'curve': 'ed25519Legacy', 'subkeys': [{}, {'sign': True}]}, None),
    ({'type': 'rsa', 'rsaBits': 2048, 'subkeys': [{'sign': True}, {}], 'passphrase': PASSPHRASE}, PASSPHRASE),
    ({'type': 'pqc', 'subkeys': [{}], 'config': {'v6Keys': True}}, None),
])
def test_same_as_the_bridge(tmp_path, monkeypatch, options, passphrase):
    node, python = _both(_generate(tmp_path, options), passphrase, monkeypatch)
    assert python == node
    if node['type'] != 'pqc-composite':
        assert sum(k['sign'] for k in node['keys']) == 1
        assert sum(k['encrypt'] for k in node['keys']) == 1


def _gpg_key(tmp_path, algo, sub):
    home = tmp_path / 'gnupg'
    home.mkdir(mode=0o700)
    base = ['gpg', '--homedir', str(home), '--batch', '--pinentry-mode', 'loopback', '--passphrase', PASSPHRASE]
    def run(args):
        return subprocess.run(base + args, capture_output=True, text=True, timeout=180)

    made = run(['--quick-generate-key', 'Kit <kit@example.com>', algo, 'sign,cert', 'never'])
    assert made.returncode == 0, made.stderr
    listed = run(['--list-keys', '--with-colons'])
    fpr = [line.split(':')[9] for line in listed.stdout.splitlines() if line.startswith('fpr:')][0]
    added = run(['--quick-add-key', fpr, sub, 'encr', 'never'])
    assert added.returncode == 0, added.stderr
    out = run(['--armor', '--export-secret-keys', fpr])
    assert out.returncode == 0 and 'PRIVATE KEY' in out.stdout, out.stderr
    subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'all'], capture_output=True, timeout=30)
    path = tmp_path / 'gpg.asc'
    path.write_text(out.stdout)
    return str(path)


@needs_node
@needs_gpg
@pytest.mark.parametrize('algo,sub', [('rsa2048', 'rsa2048'), ('ed25519', 'cv25519')])
def test_gpg_key_files_same_as_the_bridge(tmp_path, monkeypatch, algo, sub):
    node, python = _both(_gpg_key(tmp_path, algo, sub), PASSPHRASE, monkeypatch)
    assert python == node
    assert [(k['sign'], k['encrypt']) for k in python['keys']] == [(True, False), (False, True)]


@needs_gpg
def test_reads_a_gpg_key_without_node(tmp_path, monkeypatch):
    path = _gpg_key(tmp_path, 'ed25519', 'cv25519')
    monkeypatch.delenv('ONLYKEY_PGP_PARSER', raising=False)
    monkeypatch.setattr(pgp_bridge.shutil, 'which', lambda name: None)
    parsed = pgp_bridge.parse_key_file(path, PASSPHRASE)
    assert parsed['type'] == 'ecc'
    assert [(k['kind'], k['curve'], len(k['s'])) for k in parsed['keys']] == [('ecc', 1, 64), ('ecc', 4, 64)]
    with pytest.raises(RuntimeError, match='passphrase required'):
        pgp_bridge.parse_key_file(path)
    with pytest.raises(RuntimeError, match='wrong passphrase'):
        pgp_bridge.parse_key_file(path, 'not the passphrase')


def test_node_is_used_when_it_is_there(monkeypatch):
    monkeypatch.delenv('ONLYKEY_PGP_PARSER', raising=False)
    monkeypatch.setattr(pgp_bridge.shutil, 'which', lambda name: '/usr/bin/node')
    assert pgp_bridge._use_python() is False
    monkeypatch.setattr(pgp_bridge.shutil, 'which', lambda name: None)
    assert pgp_bridge._use_python() is True
    monkeypatch.setenv('ONLYKEY_PGP_PARSER', 'node')
    assert pgp_bridge._use_python() is False


def test_other_files_say_what_is_wrong(tmp_path, monkeypatch):
    monkeypatch.setenv('ONLYKEY_PGP_PARSER', 'python')
    public = tmp_path / 'pub.asc'
    public.write_text(open(os.path.join(os.path.dirname(__file__), 'test_pub.asc')).read())
    with pytest.raises(RuntimeError, match='not a PGP private key file'):
        pgp_bridge.parse_key_file(str(public))
    junk = tmp_path / 'junk.asc'
    junk.write_bytes(b'\xc5\x03\x04\x00\x00')
    with pytest.raises(RuntimeError, match='PGP parse failed'):
        pgp_bridge.parse_key_file(str(junk))


def test_key_flags_pick_the_key(monkeypatch):
    def key(algorithm, created, sigs):
        return {'body': bytes([4]) + created.to_bytes(4, 'big') + bytes([algorithm, 0]), 'sigs': sigs}

    def sig(kind, flags=None, created=10, expires=0):
        return {'type': kind, 'created': created, 'flags': flags, 'expires': expires}

    primary = key(pgp_keyfile.RSA, 100, [sig(0x13, 0x03)])
    enc = key(pgp_keyfile.RSA, 100, [sig(0x18, 0x0C)])
    old_sign = key(pgp_keyfile.RSA, 200, [sig(0x18, 0x02)])
    new_sign = key(pgp_keyfile.RSA, 300, [sig(0x18, 0x02)])
    pgp_keyfile.mark_uses(primary, [enc, old_sign, new_sign], now=1000)
    assert [k['sign'] for k in (primary, enc, old_sign, new_sign)] == [False, False, False, True]
    assert [k['encrypt'] for k in (primary, enc, old_sign, new_sign)] == [False, True, False, False]
    # A revoked or expired subkey is passed over.
    new_sign['sigs'].append(sig(0x28))
    old_sign['sigs'] = [sig(0x18, 0x02, expires=50)]
    pgp_keyfile.mark_uses(primary, [enc, old_sign, new_sign], now=1000)
    assert [k['sign'] for k in (primary, enc, old_sign, new_sign)] == [True, False, False, False]
    # No flags at all: the algorithm decides, subkey first.
    bare, sub = key(pgp_keyfile.EDDSA, 1, []), key(pgp_keyfile.ECDH, 1, [])
    pgp_keyfile.mark_uses(bare, [sub], now=1000)
    assert (bare['sign'], bare['encrypt'], sub['sign'], sub['encrypt']) == (True, False, False, True)

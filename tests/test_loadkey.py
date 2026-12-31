"""loadkey: the purpose is never guessed, and it picks the matching key from the file."""
import io
import json
import os
import shutil
import subprocess

import pytest

from onlykey import cli, pgp_bridge
from onlykey.client import OnlyKey
from onlykey.age_plugin import cli as age_cli

BRIDGE_DIR = os.path.join(os.path.dirname(pgp_bridge.__file__), 'openpgp_bridge')
needs_node = pytest.mark.skipif(not shutil.which('node'), reason='Node.js not installed')


class Recorder(OnlyKey):
    """An OnlyKey that records what would be loaded instead of sending it."""

    def __init__(self):
        self.loaded = []

    def _load_single_key(self, key_obj, slot, key_features, is_ecc=False, ecc_curve=0):
        self.loaded.append((key_obj['name'], slot, key_features))


def rsa(name, **use):
    return dict({'name': name, 'p': b'\x01' * 128, 'q': b'\x02' * 128}, **use)


PRIMARY = rsa('Primary Key', sign=True)
ENC = rsa('Subkey', encrypt=True)


def test_named_slot_needs_a_purpose():
    ok = Recorder()
    with pytest.raises(RuntimeError, match='what the key is for'):
        ok._load_parsed_keys([PRIMARY, ENC], False, 0, 4, '')
    assert ok.loaded == []


def test_purpose_picks_the_matching_key():
    ok = Recorder()
    ok._load_parsed_keys([PRIMARY, ENC], False, 0, 3, 'd')
    ok._load_parsed_keys([PRIMARY, ENC], False, 0, 4, 's')
    ok._load_parsed_keys([PRIMARY, ENC], False, 0, 2, 'b')
    assert ok.loaded == [('Subkey', 3, 'd'), ('Primary Key', 4, 's'), ('Subkey', 2, 'b')]


def test_key_number_overrides_the_choice():
    ok = Recorder()
    ok._load_parsed_keys([PRIMARY, ENC], False, 0, 4, 's', key_index=1)
    assert ok.loaded == [('Subkey', 4, 's')]
    with pytest.raises(RuntimeError, match='Key number'):
        ok._load_parsed_keys([PRIMARY, ENC], False, 0, 4, 's', key_index=2)


def test_files_without_usage_marks_use_the_usual_layout():
    a, b, c = rsa('Primary Key'), rsa('Subkey'), rsa('Subkey')
    assert OnlyKey._select_key([a, b], 's') == 0
    assert OnlyKey._select_key([a, b], 'd') == 1
    assert OnlyKey._select_key([a, b, c], 's') == 2
    assert OnlyKey._select_key([a], 'd') == 0


def test_auto_slot_is_unchanged():
    ok = Recorder()
    ok._load_parsed_keys([PRIMARY, ENC], False, 0, 99, '')
    assert ok.loaded == [('Primary Key', 2, 's'), ('Subkey', 1, 'd')]


def test_rsa_key_is_not_moved_to_another_slot():
    ok = OnlyKey.__new__(OnlyKey)
    with pytest.raises(RuntimeError, match='RSA1 to RSA4'):
        OnlyKey._load_single_key(ok, PRIMARY, 103, 's')


def test_loadkey_arguments():
    assert cli._loadkey_args(['k.asc']) == ('k.asc', 99, '', None)
    assert cli._loadkey_args(['k.asc', 'RSA4', 's']) == ('k.asc', 4, 's', None)
    assert cli._loadkey_args(['k.asc', 'ECC3', 'd', '1']) == ('k.asc', 103, 'd', 1)
    with pytest.raises(RuntimeError, match='Say what the key is for'):
        cli._loadkey_args(['k.asc', 'RSA3'])


class Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.mark.parametrize('confirm', [
    lambda **kw: cli._confirm_replace('ECC1', **kw),
    lambda **kw: age_cli.confirm_replace(101, **kw),
])
def test_generating_asks_on_a_terminal_only(confirm):
    asked = []

    def ask(answer):
        def _ask(question):
            asked.append(question)
            return answer
        return _ask

    assert confirm(stdin=Tty(), ask=ask('y')) is True
    assert confirm(stdin=Tty(), ask=ask('')) is False
    assert confirm(stdin=Tty(), ask=ask('n')) is False
    assert len(asked) == 3 and 'ECC1' in asked[0]
    # Not a terminal, or --yes: no question.
    assert confirm(stdin=io.StringIO(), ask=ask('n')) is True
    assert confirm(assume_yes=True, stdin=Tty(), ask=ask('n')) is True
    assert len(asked) == 3


def test_take_flag():
    argv = ['onlykey-cli', 'genkey', '--yes', 'ECC1', 'x', 's']
    assert cli._take_flag(argv, '--yes', '-y') is True
    assert argv == ['onlykey-cli', 'genkey', 'ECC1', 'x', 's']
    assert cli._take_flag(argv, '--yes', '-y') is False


def _generate(tmp_path, options):
    """Make a throwaway key with the bundled OpenPGP.js."""
    script = (
        "const fs=require('fs');const p=process.argv[1];"
        "let m=null;try{m=require(p)}catch(e){}"
        "const o=(m&&m.generateKey)?m:new Function(fs.readFileSync(p,'utf8')+'\\n;return openpgp;')();"
        "o.generateKey(Object.assign({userIDs:[{name:'t',email:'t@example.com'}],format:'armored'},"
        "JSON.parse(process.argv[2]))).then(k=>process.stdout.write(k.privateKey));")
    out = subprocess.run(['node', '-e', script, os.path.join(BRIDGE_DIR, 'openpgp.js'), json.dumps(options)],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    path = tmp_path / 'key.asc'
    path.write_text(out.stdout)
    return str(path)


@needs_node
def test_bridge_marks_signing_and_encryption_keys(tmp_path):
    parsed = pgp_bridge.parse_key_file(_generate(tmp_path, {'type': 'ecc', 'curve': 'ed25519Legacy'}))
    assert parsed['type'] == 'ecc'
    marks = [(k['name'], k['sign'], k['encrypt']) for k in parsed['keys']]
    assert marks == [('Primary Key', True, False), ('Subkey', False, True)]


@needs_node
def test_bridge_takes_the_passphrase_on_stdin(tmp_path):
    path = _generate(tmp_path, {'type': 'ecc', 'curve': 'ed25519Legacy', 'passphrase': 'open sesame'})
    with pytest.raises(RuntimeError, match='passphrase required'):
        pgp_bridge.parse_key_file(path)
    parsed = pgp_bridge.parse_key_file(path, 'open sesame')
    assert len(parsed['keys']) == 2 and len(parsed['keys'][0]['s']) == 64
    with pytest.raises(RuntimeError):
        pgp_bridge.parse_key_file(path, 'wrong')

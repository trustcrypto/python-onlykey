"""age -e -i: the plugin turns an identity into its recipient by asking the device."""
import base64

import pytest

pytest.importorskip("kyber_py")
pytest.importorskip("cryptography")

from onlykey.age_plugin import cli, onlykey_hid, xwing
from onlykey.age_plugin import derived_xwing as dx
from test_derived_xwing import _device_derive

FILE_KEY = bytes(range(16))


class FakeDevice:
    """Answers public-key requests like an OnlyKey with two keys."""

    opened = 0

    def __init__(self):
        type(self).opened += 1
        self.slot_pk, self.slot_decaps = SLOT_KEY
        self.label_pk, self.label_decaps = LABEL_KEY
        self.asked = []

    def xwing_getpubkey(self, slot):
        self.asked.append(('slot', slot))
        return self.slot_pk

    def derive_recipient(self, label):
        self.asked.append(('label', label))
        return self.label_pk


SLOT_KEY = _device_derive(b'\x01' * 32)
LABEL_KEY = _device_derive(b'\x02' * 32)


@pytest.fixture(autouse=True)
def fake_device(monkeypatch):
    FakeDevice.opened = 0
    monkeypatch.setattr(onlykey_hid, 'OnlyKeyPQ', FakeDevice)


def _open(stanza, decapsulate):
    enc = base64.b64decode(stanza.args[0] + '=' * (-len(stanza.args[0]) % 4))
    return xwing.open_file_key(decapsulate(enc), enc, stanza.body)


def test_slot_identity_encrypts_to_the_slot_key():
    results = cli.wrap_callback([], [cli.encode_identity(103)], [(0, FILE_KEY)])
    assert len(results) == 1
    idx, (stanza,) = results[0]
    assert idx == 0 and stanza.tag == 'mlkem768x25519'
    assert _open(stanza, SLOT_KEY[1]) == FILE_KEY


def test_derived_identity_encrypts_to_the_label_key():
    results = cli.wrap_callback([], [dx.encode_identity('backups')], [(0, FILE_KEY)])
    assert len(results) == 1
    assert _open(results[0][1][0], LABEL_KEY[1]) == FILE_KEY


def test_recipient_and_its_identity_give_one_stanza():
    recipient = cli.encode_recipient(SLOT_KEY[0])
    results = cli.wrap_callback([recipient], [cli.encode_identity(101)], [(0, FILE_KEY)])
    assert len(results) == 1


def test_recipients_alone_do_not_touch_the_device():
    recipient = cli.encode_recipient(SLOT_KEY[0])
    results = cli.wrap_callback([recipient], [], [(0, FILE_KEY), (1, FILE_KEY)])
    assert [idx for idx, _ in results] == [0, 1]
    assert FakeDevice.opened == 0


def test_empty_reply_points_at_config_mode():
    error = onlykey_hid.short_reply('X-Wing getpubkey', 0, 1216)
    assert 'config mode' in str(error) and 'got 0 bytes' in str(error)
    assert 'config mode' not in str(onlykey_hid.short_reply('X-Wing getpubkey', 64, 1216))

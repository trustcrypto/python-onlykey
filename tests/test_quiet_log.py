"""The CLI is quiet by default, and the debug log never carries payloads."""
import logging

from onlykey import cli
from onlykey.client import OnlyKey, Message, MessageField


class FakeHid:
    def __init__(self, reply=b''):
        self.written = []
        self.reply = reply

    def write(self, data):
        self.written.append(bytes(data))

    def read(self, n, timeout_ms=0):
        return list(self.reply)


def fake_key(reply=b''):
    ok = OnlyKey.__new__(OnlyKey)
    ok._hid = FakeHid(reply)
    return ok


def test_debug_is_off_unless_asked():
    assert cli._debug_requested(['onlykey-cli', 'fwversion'], {}) is False
    assert cli._debug_requested(['onlykey-cli', 'fwversion'], {'ONLYKEY_DEBUG': '0'}) is False
    assert cli._debug_requested(['onlykey-cli', 'fwversion'], {'ONLYKEY_DEBUG': '1'}) is True


def test_debug_flag_is_removed_from_argv():
    argv = ['onlykey-cli', '--debug', 'setkey', 'ECC1', 'x', 's']
    assert cli._debug_requested(argv, {}) is True
    assert argv == ['onlykey-cli', 'setkey', 'ECC1', 'x', 's']


def test_debug_log_has_no_payloads(caplog):
    secret_hex = 'a1b2c3d4' * 8
    password = 'correct horse battery'
    reply = b'top secret reply'
    ok = fake_key(reply)
    with caplog.at_level(logging.DEBUG):
        ok.send_message(msg=Message.OKSETPRIV, slot_id=101, payload='41' + secret_hex)
        ok.send_message(msg=Message.OKSETSLOT, slot_id=1, message_field=MessageField.PASSWORD,
                        payload=password, from_ascii=True)
        ok.send_message(msg=Message.OKSETPRIV, slot_id=101, payload=list(bytes.fromhex(secret_hex)))
        ok.read_bytes(64)
    assert len(ok._hid.written) == 3
    log = caplog.text
    assert log, 'expected debug lines'
    for needle in (secret_hex, password, 'top secret reply', str(list(bytes.fromhex(secret_hex)))):
        assert needle not in log

"""A locked key gives a one-line message, not a traceback."""
import pytest

from onlykey import cli


@pytest.mark.parametrize('message', cli._KEY_STATE_ERRORS)
def test_locked_key_is_a_message(monkeypatch, capsys, message):
    def locked():
        raise RuntimeError(message)
    monkeypatch.setattr(cli, 'cli', locked)
    monkeypatch.setattr(cli.atexit, 'register', lambda f: None)
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 1
    assert capsys.readouterr().err.strip() == message


def test_messages_match_the_client():
    import inspect
    from onlykey import client
    source = inspect.getsource(client.OnlyKey.read_bytes)
    for message in cli._KEY_STATE_ERRORS:
        assert message in source


def test_other_errors_are_not_hidden(monkeypatch):
    def broken():
        raise RuntimeError('something else')
    monkeypatch.setattr(cli, 'cli', broken)
    monkeypatch.setattr(cli.atexit, 'register', lambda f: None)
    with pytest.raises(RuntimeError, match='something else'):
        cli.main()

#!/usr/bin/env python3
"""age-plugin-onlykey: age encryption plugin for OnlyKey hardware tokens.

Usage:
  age-plugin-onlykey                     Interactive key management
  age-plugin-onlykey --generate          Generate X-Wing keypair on OnlyKey
  age-plugin-onlykey --identity          Print identity for use with age -i
  age-plugin-onlykey --recipient         Print recipient for use with age -r
  age-plugin-onlykey --age-plugin=STATE  Run plugin state machine (called by age)

Encryption:
  age -r age1onlykey1<pubkey> -e secret.txt > secret.age

  --recipient --native prints the same key as age's own post-quantum
  recipient (age1pq1...), which age 1.3+, typage, and rage or older age with
  age-plugin-pq encrypt to without this plugin installed. Either way the file
  is decrypted with the OnlyKey identity below.

Decryption:
  age -d -i onlykey-identity.txt secret.age > secret.txt
"""

import sys
import os
import base64
import hashlib

from onlykey.age_plugin import (
    __version__, PLUGIN_NAME, DEFAULT_XWING_SLOT, validate_ecc_slot,
)
from onlykey.age_plugin.bech32 import bech32_encode, bech32_decode
from onlykey.age_plugin.protocol import (
    Stanza, b64encode_no_pad, b64decode_no_pad,
    run_identity_v1, run_recipient_v1, notify,
)


# HRP for OnlyKey age recipients and identities
RECIPIENT_HRP = "age1onlykey"
# age's native post-quantum recipient (C2SP age.md): the same 1216-byte X-Wing
# public key, which any age 1.3+ implementation encrypts to with no plugin.
NATIVE_RECIPIENT_HRP = "age1pq"
IDENTITY_HRP = "age-plugin-onlykey-"  # uppercase AGE-PLUGIN-ONLYKEY- in file

IDENTITY_VERSION = 1
IDENTITY_FINGERPRINT_LEN = 8
XWING_RECIPIENT_LEN = 1216
XWING_STANZA_ENC_LEN = 1120
FILE_KEY_LEN = 32


def encode_recipient(pubkey: bytes) -> str:
    """Encode X-Wing public key as age recipient string."""
    return bech32_encode(RECIPIENT_HRP, pubkey)


def encode_native_recipient(pubkey: bytes) -> str:
    """Encode X-Wing public key as age's native age1pq recipient string."""
    return bech32_encode(NATIVE_RECIPIENT_HRP, pubkey)


def decode_recipient(recipient: str) -> bytes:
    """Decode age recipient string to public key bytes."""
    hrp, data = bech32_decode(recipient.lower())
    if hrp != RECIPIENT_HRP or data is None:
        raise ValueError(f"Invalid OnlyKey recipient: {recipient}")
    return data


def _print_recipients(pk: bytes):
    """The two spellings of one key, as comments in an identity file."""
    print(f"# recipient: {encode_recipient(pk)}")
    print(f"# recipient (age 1.3+, typage, rage with age-plugin-pq; no plugin needed): "
          f"{encode_native_recipient(pk)}")


def recipient_fingerprint(pubkey: bytes) -> bytes:
    """Return a short fingerprint for identity binding."""
    return hashlib.sha256(pubkey).digest()[:IDENTITY_FINGERPRINT_LEN]


def encode_identity(slot: int = DEFAULT_XWING_SLOT) -> str:
    """Encode an identity string. Contains just the slot number."""
    # Identity data: just the slot byte
    data = bytes([slot])
    return bech32_encode(IDENTITY_HRP, data).upper().replace(
        IDENTITY_HRP.upper() + "1",
        "AGE-PLUGIN-ONLYKEY-1"
    )


def decode_identity(identity: str) -> dict:
    """Decode identity string.

    Returns a mapping with ``slot``, ``fingerprint``, and ``legacy`` keys.
    Legacy one-byte identities are supported so older files continue to work.
    """
    hrp, data = bech32_decode(identity.lower())
    if hrp != IDENTITY_HRP or data is None or len(data) < 1:
        raise ValueError(f"Invalid OnlyKey identity: {identity}")

    if len(data) == 1:
        return {
            "slot": data[0],
            "fingerprint": None,
            "legacy": True,
        }

    if len(data) != 2 + IDENTITY_FINGERPRINT_LEN:
        raise ValueError(
            f"Invalid OnlyKey identity payload length: {len(data)}"
        )

    version = data[0]
    if version != IDENTITY_VERSION:
        raise ValueError(f"Unsupported OnlyKey identity version: {version}")

    return {
        "slot": data[1],
        "fingerprint": data[2:],
        "legacy": False,
    }



def confirm_replace(slot: int, assume_yes: bool = False, stdin=None, ask=None) -> bool:
    """Ask before generating into a slot: that replaces any key already there.

    The question goes to stderr, because stdout is the identity file. Scripts
    are not held up: with --yes, or when stdin is not a terminal, the answer is
    yes.
    """
    stdin = sys.stdin if stdin is None else stdin
    if assume_yes or not stdin.isatty():
        return True
    if ask is None:
        def ask(question):
            print(question, end="", file=sys.stderr, flush=True)
            return stdin.readline()
    answer = ask(f"This replaces any key already stored in ECC slot {slot} (ECC{slot - 100}). "
                 "Continue? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def cmd_generate(slot: int = DEFAULT_XWING_SLOT, assume_yes: bool = False):
    """Generate X-Wing keypair on OnlyKey and print recipient/identity."""
    from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ

    if not confirm_replace(slot, assume_yes):
        print("Nothing was changed.", file=sys.stderr)
        sys.exit(1)
    print(f"Generating X-Wing keypair on OnlyKey (ECC slot {slot})...", file=sys.stderr)
    dev = OnlyKeyPQ()
    pk = dev.xwing_keygen(slot)

    recipient = encode_recipient(pk)
    identity = encode_identity(slot)

    print("# X-Wing public key (produces native age mlkem768x25519 stanzas)", file=sys.stderr)
    print(f"# Recipient: {recipient}", file=sys.stderr)
    print(file=sys.stderr)

    # Print identity to stdout (for saving to file)
    print(f"# created: {__import__('datetime').datetime.now().isoformat()}")
    _print_recipients(pk)
    print(identity)


def cmd_recipient(slot: int = DEFAULT_XWING_SLOT, native: bool = False):
    """Print the X-Wing public key in the given ECC slot as an age recipient."""
    from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ

    dev = OnlyKeyPQ()
    pk = dev.xwing_getpubkey(slot)
    print(encode_native_recipient(pk) if native else encode_recipient(pk))


def cmd_identity(slot: int = DEFAULT_XWING_SLOT):
    """Print an identity file for use with age -i."""
    identity = encode_identity(slot)
    print(f"# age-plugin-onlykey identity (X-Wing ECC slot {slot})")
    print(identity)


def cmd_generate_derived(label: str):
    """Derive a label-based X-Wing key on OnlyKey; print recipient + identity.

    Nothing is stored on the device — the key is reproduced on demand from
    (web-and-agent derivation key, label), so the SAME OnlyKey and
    label produce the same key in the web app (interoperable age files)."""
    from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ
    from onlykey.age_plugin import derived_xwing as dx

    print(f"Deriving X-Wing key on OnlyKey (label {label!r})...", file=sys.stderr)
    dev = OnlyKeyPQ()
    pk = dev.derive_recipient(label)
    recipient = encode_recipient(pk)
    print(f"# Recipient: {recipient}", file=sys.stderr)
    print(f"# created: {__import__('datetime').datetime.now().isoformat()}")
    _print_recipients(pk)
    print(dx.encode_identity(label))


def cmd_recipient_derived(label: str, native: bool = False):
    """Print the derived X-Wing recipient for a label."""
    from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ

    dev = OnlyKeyPQ()
    pk = dev.derive_recipient(label)
    print(encode_native_recipient(pk) if native else encode_recipient(pk))


def cmd_identity_derived(label: str):
    """Print a derived (label-based) identity for use with age -i."""
    from onlykey.age_plugin import derived_xwing as dx

    print(f"# age-plugin-onlykey derived identity (label {label!r})")
    print(dx.encode_identity(label))


def _parse_onlykey_identities(identities):
    parsed = []
    for identity in identities:
        try:
            parsed.append(decode_identity(identity))
        except ValueError:
            continue
    return parsed


def _decode_xwing_stanza(stanza):
    """Return the validated 1120-byte X-Wing ciphertext from a stanza, or None
    if it is not an mlkem768x25519 stanza. Raises ValueError on a malformed one."""
    if stanza.tag != "mlkem768x25519":
        return None
    if len(stanza.args) != 1:
        raise ValueError(
            f"Malformed mlkem768x25519 stanza: expected 1 arg, got {len(stanza.args)}"
        )
    try:
        enc = b64decode_no_pad(stanza.args[0])
    except Exception as exc:
        raise ValueError(
            "Malformed mlkem768x25519 stanza: invalid base64 ciphertext"
        ) from exc
    if len(enc) != XWING_STANZA_ENC_LEN:
        raise ValueError(
            f"Malformed mlkem768x25519 stanza: ciphertext must be {XWING_STANZA_ENC_LEN} bytes, got {len(enc)}"
        )
    if len(stanza.body) != FILE_KEY_LEN:
        raise ValueError(
            f"Malformed mlkem768x25519 stanza body: expected {FILE_KEY_LEN} bytes, got {len(stanza.body)}"
        )
    return enc


def unwrap_callback(identities, stanzas_per_file):
    """Plugin identity-v1 callback: unwrap file keys using OnlyKey.

    Supports BOTH identity models: slot-based (a key stored in an ECC slot) and
    derived (label-based split custody, interoperable with the web app).
    """
    from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ
    from onlykey.age_plugin.xwing import open_file_key
    from onlykey.age_plugin import derived_xwing as dx

    results = []
    parsed_identities = _parse_onlykey_identities(identities)
    derived_labels = [d["label"] for d in (dx.decode_identity(s) for s in identities) if d]
    if not parsed_identities and not derived_labels:
        print("No valid OnlyKey identity supplied.", file=sys.stderr)
        return results

    dev = OnlyKeyPQ()

    # ---- Derived (label-based) identities --------------------------------
    # The device derives the whole X-Wing keypair on demand and decapsulates
    # both halves itself. Same OnlyKey + same label => the same key as the web
    # app.
    #
    # The recipient lookup that used to happen here has gone with split
    # custody: it existed only to get pk_X and the ML-KEM seed into
    # split_decapsulate(), and the device now needs neither from us.
    for label in derived_labels:
        for file_idx, stanzas in stanzas_per_file.items():
            for stanza in stanzas:
                enc = _decode_xwing_stanza(stanza)
                if enc is None:
                    continue
                try:
                    ss = dev.derive_decaps(label, enc)
                    file_key = open_file_key(ss, enc, stanza.body)
                    results.append((file_idx, file_key))
                    break
                except Exception as e:
                    # Through the `msg` channel, not stderr: age discards a
                    # plugin's stderr and reports its own generic
                    # "no identity matched any of the recipients", so the
                    # device's actual words - "Timeout occured while waiting
                    # for confirmation on OnlyKey", "OnlyKey is locked" - never
                    # reached the user. Same gap the prompt had, on the error
                    # path instead: measured 2026-09-21, where a missed button
                    # press was indistinguishable from a wrong identity.
                    notify(f"derived unwrap failed: {e}")
                    print(f"derived unwrap failed: {e}", file=sys.stderr)
                    continue

    if not parsed_identities:
        return results

    # The identity carries the ECC slot the key lives in; any of the 32 ECC
    # slots (101-132) is valid. Query that slot's public key and match it.
    matching_identity = None
    matching_slot = None
    for identity in parsed_identities:
        try:
            slot = validate_ecc_slot(identity["slot"])
        except ValueError:
            continue
        try:
            device_pubkey = dev.xwing_getpubkey(slot)
        except Exception as exc:
            print(f"Could not read X-Wing key in slot {slot}: {exc}", file=sys.stderr)
            continue
        if len(device_pubkey) != XWING_RECIPIENT_LEN:
            continue
        if (identity["fingerprint"] is None
                or identity["fingerprint"] == recipient_fingerprint(device_pubkey)):
            matching_identity = identity
            matching_slot = slot
            break

    if matching_identity is None:
        print(
            "OnlyKey identity does not match the connected device's X-Wing public key.",
            file=sys.stderr,
        )
        return results

    for file_idx, stanzas in stanzas_per_file.items():
        for stanza in stanzas:
            # We only handle mlkem768x25519 stanzas
            if stanza.tag != "mlkem768x25519":
                continue

            if len(stanza.args) != 1:
                raise ValueError(
                    f"Malformed mlkem768x25519 stanza: expected 1 arg, got {len(stanza.args)}"
                )

            # Parse the ciphertext from the stanza argument
            try:
                enc = b64decode_no_pad(stanza.args[0])
            except Exception as exc:
                raise ValueError(
                    "Malformed mlkem768x25519 stanza: invalid base64 ciphertext"
                ) from exc

            if len(enc) != XWING_STANZA_ENC_LEN:
                raise ValueError(
                    f"Malformed mlkem768x25519 stanza: ciphertext must be {XWING_STANZA_ENC_LEN} bytes, got {len(enc)}"
                )

            # Body must be exactly 32 bytes
            if len(stanza.body) != FILE_KEY_LEN:
                raise ValueError(
                    f"Malformed mlkem768x25519 stanza body: expected {FILE_KEY_LEN} bytes, got {len(stanza.body)}"
                )


            # Send ciphertext to OnlyKey for decapsulation (in the matched slot)
            ss = dev.xwing_decaps(enc, slot=matching_slot)

            # Use shared secret to decrypt the file key via HPKE
            try:
                file_key = open_file_key(ss, enc, stanza.body)
                results.append((file_idx, file_key))
                break  # Found a matching stanza for this file
            except Exception as e:
                print(f"HPKE unwrap failed: {e}", file=sys.stderr)
                continue

    return results


def wrap_callback(recipients, identities, file_keys):
    """Plugin recipient-v1 callback: wrap file keys for OnlyKey recipients.

    age passes identities here when encrypting with ``age -e -i``. Each one is
    turned into its recipient by asking the OnlyKey for the public key: the
    key in the identity's slot, or the key derived from its label.
    """
    from onlykey.age_plugin.xwing import xwing_encaps_host, seal_file_key
    from onlykey.age_plugin import derived_xwing as dx

    results = []
    pubkeys = []

    for recipient in recipients:
        try:
            pk = decode_recipient(recipient)
        except ValueError:
            continue

        if len(pk) != 1216:
            continue
        pubkeys.append(pk)

    if identities:
        from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ
        dev = None
        for identity in identities:
            derived = dx.decode_identity(identity)
            if derived:
                dev = dev or OnlyKeyPQ()
                pubkeys.append(bytes(dev.derive_recipient(derived["label"])))
                continue
            try:
                slot = validate_ecc_slot(decode_identity(identity)["slot"])
            except ValueError:
                continue
            dev = dev or OnlyKeyPQ()
            pubkeys.append(bytes(dev.xwing_getpubkey(slot)))

    seen = set()
    for pk in pubkeys:
        if pk in seen:
            continue
        seen.add(pk)

        for file_idx, file_key in file_keys:
            # X-Wing encapsulate (host-side)
            ss, enc = xwing_encaps_host(pk)

            # HPKE seal the file key
            body = seal_file_key(ss, enc, file_key)

            stanza = Stanza(
                "mlkem768x25519",
                [b64encode_no_pad(enc)],
                body,
            )
            results.append((file_idx, [stanza]))

    return results


def use_lf_stdout(stream=None):
    """Write LF line endings on stdout, as age's plugin protocol requires.

    On Windows text-mode stdout turns every newline into CRLF, and age rejects
    each stanza as malformed.
    """
    stream = sys.stdout if stream is None else stream
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(newline="\n")


def main():
    """Main entry point."""
    args = sys.argv[1:]

    # Plugin state machine mode (called by age)
    for arg in args:
        if arg.startswith("--age-plugin="):
            use_lf_stdout()
            state_machine = arg.split("=", 1)[1]
            if state_machine == "identity-v1":
                run_identity_v1(unwrap_callback)
                return
            elif state_machine == "recipient-v1":
                run_recipient_v1(wrap_callback)
                return
            else:
                print(f"Unknown state machine: {state_machine}", file=sys.stderr)
                sys.exit(1)

    # Derived (label-based) mode: --derived --label NAME. No slot; the key is
    # reproduced on demand and interoperates with the web app.
    derived = "--derived" in args
    label = None
    for i, arg in enumerate(args):
        if arg == "--label" and i + 1 < len(args):
            label = args[i + 1]
        elif arg.startswith("--label="):
            label = arg.split("=", 1)[1]
    if derived:
        if not label:
            print("Error: --derived requires --label <name>", file=sys.stderr)
            sys.exit(1)
        if "--generate" in args or "-g" in args:
            cmd_generate_derived(label)
        elif "--recipient" in args or "-r" in args:
            cmd_recipient_derived(label, native="--native" in args)
        elif "--identity" in args or "-i" in args:
            cmd_identity_derived(label)
        elif "--version" in args or "-v" in args:
            print(f"age-plugin-onlykey {__version__}")
        else:
            print(__doc__)
        return

    # Optional --slot N / --slot=N selects which ECC slot (101-132) holds the key.
    slot = DEFAULT_XWING_SLOT
    for i, arg in enumerate(args):
        if arg == "--slot" and i + 1 < len(args):
            slot = args[i + 1]
        elif arg.startswith("--slot="):
            slot = arg.split("=", 1)[1]
    try:
        slot = validate_ecc_slot(slot)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    # Direct invocation modes
    if "--generate" in args or "-g" in args:
        cmd_generate(slot, assume_yes="--yes" in args or "-y" in args)
    elif "--recipient" in args or "-r" in args:
        cmd_recipient(slot, native="--native" in args)
    elif "--identity" in args or "-i" in args:
        cmd_identity(slot)
    elif "--version" in args or "-v" in args:
        print(f"age-plugin-onlykey {__version__}")
    elif "--help" in args or "-h" in args:
        print(__doc__)
    else:
        # Interactive mode
        print(f"age-plugin-onlykey v{__version__}")
        print(f"Post-quantum encryption for OnlyKey hardware tokens")
        print()
        print("Commands:")
        print("  --generate    Generate X-Wing keypair on OnlyKey")
        print("  --recipient   Print recipient (public key) for encryption")
        print("  --native      With --recipient: print it as age1pq1... (no plugin needed to encrypt)")
        print("  --identity    Print identity file for decryption")
        print("  --slot N      User ECC slot 101-116 to use (default 101)")
        print("  --yes         With --generate: do not ask before replacing the key in the slot")
        print("  --help        Show full help")
        print()
        print("Quick start:")
        print("  age-plugin-onlykey --generate > onlykey-identity.txt")
        print("  age -r $(age-plugin-onlykey --recipient) -e secret.txt > secret.age")
        print("  age -d -i onlykey-identity.txt secret.age > secret.txt")


if __name__ == "__main__":
    main()

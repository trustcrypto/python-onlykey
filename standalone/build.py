"""Build standalone onlykey-cli and age-plugin-onlykey executables.

One file each, with Python and every dependency inside, so nothing has to be
installed first (no Python, no pip). On Windows the result is
onlykey-cli.exe and age-plugin-onlykey.exe.

    pip install ".[age]" pyinstaller
    python standalone/build.py            # -> dist/

The PGP commands that use the OpenPGP.js bridge still need Node.js on PATH,
as they do with the pip install; the bridge's .js files are bundled.
"""
import os
import sys

import PyInstaller.__main__

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BRIDGE = os.path.join(ROOT, 'onlykey', 'openpgp_bridge')

COMMON = [
    '--onefile',
    '--noconfirm',
    '--clean',
    # `onlykey-cli version` reads the version from the package metadata.
    '--copy-metadata', 'onlykey',
    '--collect-data', 'fido2',
    '--distpath', os.path.join(ROOT, 'dist'),
    '--workpath', os.path.join(ROOT, 'build', 'pyinstaller'),
    '--specpath', os.path.join(ROOT, 'build', 'pyinstaller'),
]


def build(name, entry, extra=()):
    PyInstaller.__main__.run(COMMON + list(extra) + ['--name', name, os.path.join(HERE, entry)])


def main():
    build('onlykey-cli', 'onlykey_cli_entry.py', [
        '--add-data', BRIDGE + os.pathsep + 'onlykey/openpgp_bridge',
    ])
    if '--cli-only' not in sys.argv:
        build('age-plugin-onlykey', 'age_plugin_entry.py', [
            '--collect-submodules', 'kyber_py',
        ])


if __name__ == '__main__':
    main()

"""PyInstaller entry point for the standalone age-plugin-onlykey."""
import sys

from onlykey.age_plugin.cli import main

if __name__ == '__main__':
    sys.exit(main())

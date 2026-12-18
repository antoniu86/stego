"""
Steganography Tool
Hide encrypted data in files via the CLI.
"""

__author__ = 'Stego Team'

from .core import __version__  # noqa: F401
from .core import (DamagedFile, NeedsNewerCryptography, StegoCore, StegoError,
                   UnsupportedSettings, WrongPassword)

__all__ = ['StegoCore', 'StegoError', 'WrongPassword', 'DamagedFile',
           'UnsupportedSettings', 'NeedsNewerCryptography']

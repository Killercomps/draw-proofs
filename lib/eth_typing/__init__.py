"""Stand-in for the two type names py_ecc's BLS code imports from eth_typing.

They are type hints only (aliases of bytes) and take no part in any check.
Used only when the real eth_typing is not installed: verify.py puts this
folder at the END of sys.path.
"""
from typing import NewType

BLSPubkey = NewType("BLSPubkey", bytes)
BLSSignature = NewType("BLSSignature", bytes)

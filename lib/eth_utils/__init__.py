"""Stand-in for the one name py_ecc's BLS code imports from eth_utils.

An exception class raised on malformed input. Used only when the real
eth_utils is not installed: verify.py puts this folder at the END of sys.path.
"""


class ValidationError(Exception):
    pass

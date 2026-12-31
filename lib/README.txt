Libraries bundled so verify.py can check drand's BLS signature with nothing
installed (for example inside ChatGPT or Claude, which cannot pip install).

  py_ecc/                  py_ecc 8.0.0 (https://github.com/ethereum/py_ecc), MIT licence,
                           UNMODIFIED. Every file's SHA-256 is in
                           py_ecc-8.0.0.dist-info/RECORD; verify.py checks them before use.
                           Compare with the wheel on https://pypi.org/project/py-ecc/8.0.0/
  py_ecc-8.0.0.dist-info/  its metadata, licence and RECORD
  eth_typing/, eth_utils/  two tiny stand-ins (two type names, one exception class) for
                           py_ecc's only outside imports. Read them: they are a few lines.

If py_ecc is already installed, verify.py uses that instead and ignores this folder.

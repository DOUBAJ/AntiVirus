"""EICAR standard anti-virus test file (https://www.eicar.org).

The 68-byte string is assembled at runtime so that the *source code* of this project
is not itself flagged by Windows Defender or other antivirus products.
It is harmless: it is not a virus, only a string every AV agrees to detect.
"""
import hashlib

_P1 = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$"
_P2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
_P3 = "$H+H*"
EICAR = (_P1 + _P2 + _P3).encode("ascii")
assert len(EICAR) == 68
EICAR_MD5 = hashlib.md5(EICAR).hexdigest()
EICAR_SHA256 = hashlib.sha256(EICAR).hexdigest()

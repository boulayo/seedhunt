# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""What the tests compare the program with: seeds, keys and addresses derived here with hashlib and bip_utils, never
with code of the program."""
import hashlib, unicodedata
from bip_utils import (Bip32Slip10Secp256k1, EthAddrEncoder, P2PKHAddrEncoder, P2SHAddrEncoder, P2WPKHAddrEncoder)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# the scripts between whose characters Electrum drops a blank: CJK_INTERVALS of electrum/mnemonic.py
CJK = [(0x4E00, 0x9FFF), (0x3400, 0x4DBF), (0x20000, 0x2A6DF), (0x2A700, 0x2B73F), (0x2B740, 0x2B81F), (0xF900, 0xFAFF),
       (0x2F800, 0x2FA1D), (0x3190, 0x319F), (0x2E80, 0x2EFF), (0x2F00, 0x2FDF), (0x31C0, 0x31EF), (0x2FF0, 0x2FFF),
       (0xE0100, 0xE01EF), (0x3100, 0x312F), (0x31A0, 0x31BF), (0xFF00, 0xFFEF), (0x3040, 0x309F), (0x30A0, 0x30FF),
       (0x31F0, 0x31FF), (0x1B000, 0x1B0FF), (0xAC00, 0xD7AF), (0x1100, 0x11FF), (0xA960, 0xA97F), (0xD7B0, 0xD7FF),
       (0x3130, 0x318F), (0xA4D0, 0xA4FF), (0x16F00, 0x16F9F), (0xA000, 0xA48F), (0xA490, 0xA4CF)]


def b58check(b):
    b += hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4]
    n, s = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def nfkd(text):
    """What BIP39 does to a phrase and to a passphrase before hashing them."""
    return unicodedata.normalize("NFKD", text).encode("utf-8")


def electrum_fold(text):
    """What Electrum does to them (normalize_text of electrum/mnemonic.py): NFKD, lower case, no accents, single blanks,
    and no blank between two characters of the scripts of CJK."""
    text = unicodedata.normalize("NFKD", text).lower()
    text = " ".join("".join(c for c in text if not unicodedata.combining(c)).split())
    cjk = lambda c: any(lo <= ord(c) <= hi for lo, hi in CJK)
    return "".join(c for i, c in enumerate(text) if not (c == " " and cjk(text[i - 1]) and cjk(text[i + 1])))


def bip39_seed(phrase, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", nfkd(phrase), b"mnemonic" + nfkd(passphrase), 2048)


def electrum_seed(phrase, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", electrum_fold(phrase).encode(), b"electrum" + electrum_fold(passphrase).encode(), 2048)


def address(seed, path, kind="1"):
    """The address of a seed at a path, and its private key the two ways FOUND.txt writes it: as a WIF and as a number."""
    node = Bip32Slip10Secp256k1.FromSeed(seed)
    if path != "m":
        node = node.DerivePath(path)
    pub, prv = node.PublicKey().RawCompressed().ToBytes(), node.PrivateKey().Raw().ToBytes()
    encode = {"1": lambda: P2PKHAddrEncoder.EncodeKey(pub, net_ver=b"\x00"), "3": lambda: P2SHAddrEncoder.EncodeKey(pub, net_ver=b"\x05"),
              "bc1q": lambda: P2WPKHAddrEncoder.EncodeKey(pub, hrp="bc"), "ltc": lambda: P2PKHAddrEncoder.EncodeKey(pub, net_ver=b"\x30"),
              "eth": lambda: EthAddrEncoder.EncodeKey(pub)}[kind]
    return encode(), b58check(b"\x80" + prv + b"\x01"), prv.hex()

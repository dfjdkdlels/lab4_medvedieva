"""Перевірка ключа: формат, слабкі ключі, парність."""

import sys

# Слабкі (перші 4) та напівслабкі (12) ключі
BAD_KEYS = """
0101010101010101 FEFEFEFEFEFEFEFE E0E0E0E0F1F1F1F1 1F1F1F1F0E0E0E0E
011F011F010E010E 1F011F010E010E01 01E001E001F101F1 E001E001F101F101
01FE01FE01FE01FE FE01FE01FE01FE01 1FE01FE00EF10EF1 E01FE01FF10EF10E
1FFE1FFE0EFE0EFE FE1FFE1FFE0EFE0E E0FEE0FEF1FEF1FE FEE0FEE0FEF1FEF1
""".split()


def without_parity(key):
    return bytes(byte & 0xFE for byte in key)


def read_key(text):
    """Перетворює 16 hex-символів на ключ і перевіряє його."""
    key = bytes.fromhex(text)
    if len(text) != 16 or len(key) != 8:
        raise ValueError("ключ має містити 16 hex-символів")
    for bad in BAD_KEYS:
        if without_parity(key) == without_parity(bytes.fromhex(bad)):
            raise ValueError("слабкий або напівслабкий ключ відхилено")
    if any(bin(byte).count("1") % 2 == 0 for byte in key):
        print("Попередження: порушено непарну парність ключа", file=sys.stderr)
    return key

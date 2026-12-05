"""Доповнення PKCS#7, режим CBC та CBC-MAC."""

import os

from des import make_subkeys, process_block


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def pad(data):
    """PKCS#7: від 1 до 8 байтів, кожен дорівнює їх кількості."""
    n = 8 - len(data) % 8
    return data + bytes([n]) * n


def unpad(data):
    n = data[-1]
    if n < 1 or n > 8 or data[-n:] != bytes([n]) * n:
        raise ValueError("неправильне доповнення")
    return data[:-n]


def cbc_encrypt(data, key, iv=None):
    """Результат: IV та шифротекст."""
    if iv is None:
        iv = os.urandom(8)
    subkeys = make_subkeys(key)
    data = pad(data)
    result = [iv]
    for i in range(0, len(data), 8):
        block = xor(data[i:i + 8], result[-1])
        result.append(process_block(block, subkeys))
    return b"".join(result)


def cbc_decrypt(data, key):
    if len(data) < 16 or len(data) % 8 != 0:
        raise ValueError("неправильна довжина шифрованого файлу")
    subkeys = make_subkeys(key)[::-1]
    result = []
    for i in range(8, len(data), 8):
        block = process_block(data[i:i + 8], subkeys)
        result.append(xor(block, data[i - 8:i]))
    return unpad(b"".join(result))


def mac(data, key):
    """CBC-MAC: нульовий IV, відповідь - останній блок."""
    return cbc_encrypt(data, key, iv=bytes(8))[-8:]

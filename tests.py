"""Тестові вектори та обов'язкові тести."""

import hashlib
import os
import unittest

from des import decrypt_block, encrypt_block
from modes import cbc_decrypt, cbc_encrypt, mac

KEY = bytes.fromhex("0123456789ABCDEF")
TEXT = b"Now is the time for all "


def read_file(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), "rb") as file:
        return file.read()


class Tests(unittest.TestCase):
    def test_blocks(self):
        for key, plain, expected in (
                ("133457799BBCDFF1", bytes.fromhex("0123456789ABCDEF"), "85E813540F0AB405"),
                ("0123456789ABCDEF", b"Now is t", "3FA40E8A984D4815")):
            key = bytes.fromhex(key)
            cipher = encrypt_block(plain, key)
            self.assertEqual(cipher.hex().upper(), expected)
            self.assertEqual(decrypt_block(cipher, key), plain)

    def test_cbc(self):
        result = cbc_encrypt(TEXT, KEY, iv=bytes.fromhex("1234567890ABCDEF"))
        self.assertEqual(result[8:32].hex().upper(),
                         "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6")

    def test_mac(self):
        self.assertEqual(mac(TEXT, KEY).hex().upper(), "11B27D834A55577B")
        self.assertEqual(mac(b"", KEY).hex().upper(), "086F9A1D74C94D4E")

    def test_round_trip(self):
        files = {"порожній": b"", "1 байт": b"A", "8 байтів": b"12345678",
                 "8k+1 байтів": bytes(81), "зображення": read_file("image.bmp"),
                 "кирилиця": read_file("cyrillic.txt")}
        for name, data in files.items():
            result = cbc_decrypt(cbc_encrypt(data, KEY), KEY)
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(hashlib.sha256(result).hexdigest(), digest)
            print(f"\n{name}: {len(data)} байтів, SHA-256 {digest[:16]} збігається", end="")

    def test_mac_detects_changes(self):
        data = read_file("cyrillic.txt")
        tag = mac(data, KEY)
        changed = bytes([data[0] ^ 1]) + data[1:]
        self.assertNotEqual(mac(changed, KEY), tag)
        self.assertNotEqual(mac(data, bytes.fromhex("133457799BBCDFF1")), tag)


if __name__ == "__main__":
    unittest.main(verbosity=2)

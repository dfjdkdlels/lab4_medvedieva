"""Ядро DES. Біти зберігаються як рядок із символів '0' та '1'."""

from tables import E, FP, IP, P, PC1, PC2, SBOXES, SHIFTS


def to_bits(data):
    return "".join(format(byte, "08b") for byte in data)


def to_bytes(bits):
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def permute(bits, table):
    """Перестановка за таблицею (позиції нумеруються з 1)."""
    return "".join(bits[i - 1] for i in table)


def xor_bits(a, b):
    return "".join("0" if x == y else "1" for x, y in zip(a, b))


def make_subkeys(key):
    """16 раундових ключів по 48 бітів."""
    bits = permute(to_bits(key), PC1)
    c, d = bits[:28], bits[28:]
    subkeys = []
    for shift in SHIFTS:
        c = c[shift:] + c[:shift]
        d = d[shift:] + d[:shift]
        subkeys.append(permute(c + d, PC2))
    return subkeys


def f(right, subkey):
    """Функція Фейстеля: розширення E, XOR із ключем, S-блоки, перестановка P."""
    x = xor_bits(permute(right, E), subkey)
    result = ""
    for i in range(8):
        six = x[6 * i:6 * i + 6]
        row = int(six[0] + six[5], 2)
        column = int(six[1:5], 2)
        result += format(SBOXES[i][row][column], "04b")
    return permute(result, P)


def process_block(block, subkeys, show=False):
    """Шифрування одного блока: IP, 16 раундів, обмін половин, FP."""
    bits = permute(to_bits(block), IP)
    left, right = bits[:32], bits[32:]
    for number, subkey in enumerate(subkeys, 1):
        left, right = right, xor_bits(left, f(right, subkey))
        if show:
            print(f"{number:2d}  K={int(subkey, 2):012X}  "
                  f"L={int(left, 2):08X}  R={int(right, 2):08X}")
    return to_bytes(permute(right + left, FP))


def encrypt_block(block, key):
    return process_block(block, make_subkeys(key))


def decrypt_block(block, key):
    """Розшифрування відрізняється лише зворотним порядком ключів."""
    return process_block(block, make_subkeys(key)[::-1])

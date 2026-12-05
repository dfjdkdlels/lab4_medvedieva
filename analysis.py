"""Ланцюжок CBC та два пункти аналізу: поширення помилки, ECB проти CBC."""

from des import encrypt_block, make_subkeys, process_block
from modes import cbc_decrypt, cbc_encrypt, pad, xor

KEY = bytes.fromhex("0123456789ABCDEF")
IV = bytes.fromhex("1234567890ABCDEF")


def chain():
    """Покрокове шифрування в режимі CBC."""
    print("== Ланцюжок CBC")
    data = pad(b"Now is the time for all ")
    previous = IV
    for i in range(0, len(data), 8):
        block = data[i:i + 8]
        mixed = xor(block, previous)
        previous = encrypt_block(mixed, KEY)
        print(f"P={block.hex()}  P xor C={mixed.hex()}  C={previous.hex()}")


def error_propagation():
    """Інвертуємо один біт у другому блоці шифротексту."""
    print("== Поширення помилки")
    plain = b"BLOCK-01BLOCK-02BLOCK-03BLOCK-04"
    data = bytearray(cbc_encrypt(plain, KEY, iv=IV))
    data[16] ^= 1
    result = cbc_decrypt(bytes(data), KEY)
    for i in range(0, len(plain), 8):
        difference = xor(plain[i:i + 8], result[i:i + 8])
        count = bin(int.from_bytes(difference, "big")).count("1")
        print(f"P{i // 8 + 1}: {result[i:i + 8].hex()}  змінено бітів: {count}")


def ecb_and_cbc():
    """Шифруємо пікселі BMP, заголовок лишаємо без змін."""
    print("== ECB проти CBC")
    with open("image.bmp", "rb") as file:
        image = file.read()
    start = int.from_bytes(image[10:14], "little")
    header, pixels = image[:start], image[start:]
    size = len(pixels) // 8 * 8
    subkeys = make_subkeys(KEY)
    ecb = b"".join(process_block(pixels[i:i + 8], subkeys) for i in range(0, size, 8))
    cbc = cbc_encrypt(pixels[:size], KEY, iv=IV)[8:8 + size]
    for name, result in (("ecb.bmp", ecb), ("cbc.bmp", cbc)):
        with open(name, "wb") as file:
            file.write(header + result + pixels[size:])
        unique = len({result[i:i + 8] for i in range(0, size, 8)})
        print(f"{name}: різних блоків {unique} з {size // 8}")


chain()
error_propagation()
ecb_and_cbc()

"""Командний рядок програми."""

import getpass
import sys

from des import make_subkeys, process_block
from keys import read_key
from modes import cbc_decrypt, cbc_encrypt, mac

USAGE = """sh run.sh enc    KEYHEX вхід вихід
sh run.sh dec    KEYHEX вхід вихід
sh run.sh mac    KEYHEX вхід
sh run.sh verify KEYHEX вхід TAGHEX
sh run.sh interactive
sh run.sh trace  KEYHEX BLOCKHEX"""


def read_file(path):
    with open(path, "rb") as file:
        return file.read()


def write_file(path, data):
    with open(path, "wb") as file:
        file.write(data)


def run(args):
    """Виконує одну команду та повертає код завершення."""
    match args:
        case ["enc", key, source, target]:
            write_file(target, cbc_encrypt(read_file(source), read_key(key)))
        case ["dec", key, source, target]:
            write_file(target, cbc_decrypt(read_file(source), read_key(key)))
        case ["mac", key, source]:
            print(mac(read_file(source), read_key(key)).hex().upper())
        case ["verify", key, source, tag]:
            if mac(read_file(source), read_key(key)) != bytes.fromhex(tag):
                print("FAIL")
                return 1
            print("OK")
        case ["trace", key, block]:
            result = process_block(bytes.fromhex(block),
                                   make_subkeys(bytes.fromhex(key)), show=True)
            print("Результат:", result.hex().upper())
        case ["interactive"]:
            return run(ask())
        case _:
            print(USAGE)
            return 2
    return 0


def ask():
    """Інтерактивний режим: ключ не відображається на екрані."""
    command = input("Режим (enc/dec/mac/verify): ")
    if command not in ("enc", "dec", "mac", "verify"):
        raise ValueError("невідомий режим")
    source = input("Вхідний файл: ")
    args = [command, getpass.getpass("Ключ: "), source]
    if command in ("enc", "dec"):
        args.append(input("Вихідний файл: "))
    if command == "verify":
        args.append(input("MAC: "))
    return args


try:
    sys.exit(run(sys.argv[1:]))
except (ValueError, OSError) as error:
    print("Помилка:", error, file=sys.stderr)
    sys.exit(2)

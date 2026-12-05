#!/bin/sh
# Encrypt-then-MAC з різними ключами
K_ENC=0123456789ABCDEF
K_MAC=133457799BBCDFF1

sh run.sh enc $K_ENC cyrillic.txt message.enc
TAG=$(sh run.sh mac $K_MAC message.enc)
echo "MAC: $TAG"

echo "Перевірка і розшифрування:"
sh run.sh verify $K_MAC message.enc $TAG && sh run.sh dec $K_ENC message.enc message.dec
cmp cyrillic.txt message.dec && echo "файли однакові"

echo "Пошкоджений файл:"
cp message.enc bad.enc
printf 'X' >> bad.enc
sh run.sh verify $K_MAC bad.enc $TAG || echo "не розшифровуємо"

rm message.enc message.dec bad.enc

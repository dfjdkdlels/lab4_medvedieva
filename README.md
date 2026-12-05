# Лабораторна робота 4: DES, CBC, CBC-MAC

Потрібен Python 3.10+, сторонні бібліотеки не потрібні.

```sh
sh run.sh enc    KEYHEX вхід вихід
sh run.sh dec    KEYHEX вхід вихід
sh run.sh mac    KEYHEX вхід
sh run.sh verify KEYHEX вхід TAGHEX
sh run.sh interactive
sh run.sh trace  KEYHEX BLOCKHEX

python3 tests.py      # тести
python3 analysis.py   # аналіз, створює ecb.bmp і cbc.bmp
sh demo.sh            # Encrypt-then-MAC
```

| Файл | Вміст |
|---|---|
| tables.py | таблиці DES |
| des.py | ядро DES |
| modes.py | доповнення, CBC, MAC |
| keys.py | перевірка ключа |
| main.py | командний рядок |

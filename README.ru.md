[English](README.md) · **Русский**

# stegacrypt — стеганография PNG и аутентифицированное шифрование

![stegacrypt](assets/header.svg)

Локальная CLI-утилита и библиотека Python для шифрования файлов/сообщений AES-256-GCM и RSA-OAEP с последующим встраиванием контейнера в PNG. Раздельные модули криптографии, формата, изображений и файлового вывода позволяют тестировать каждый слой.

**Экспериментальный инженерный проект, не прошедший независимый аудит безопасности.** LSB-встраивание обнаружимо, а пересжатие уничтожает данные.

## Установка

Python 3.10+. Скачайте wheel и SHA256SUMS из [релиза 3.0.0](https://github.com/l0s33r/stegacrypt/releases/tag/v3.0.0), проверьте контрольную сумму (Linux: `sha256sum -c SHA256SUMS`; macOS: `shasum -a 256 -c SHA256SUMS`; Windows: `Get-FileHash`), затем установите в виртуальном окружении:

```sh
python -m pip install https://github.com/l0s33r/stegacrypt/releases/download/v3.0.0/stegacrypt-3.0.0-py3-none-any.whl
stegacrypt --version
```

Зависимости: cryptography и Pillow. См. [модель угроз и текущие предупреждения](docs/SECURITY.md).

## Пример работы

```sh
stegacrypt keygen recipient
stegacrypt fingerprint recipient_public.key
stegacrypt capacity cover.jpeg -k recipient_public.key
stegacrypt hide -i cover.jpeg -k recipient_public.key -o carrier.png -f message.bin
stegacrypt inspect carrier.png --json
stegacrypt reveal -i carrier.png -k recipient_private.key -o recovered.bin
```

Закрытый ключ защищён паролем по умолчанию. Отпечаток открытого ключа сверяйте через доверенный канал. `inspect` не проверяет криптографическую подлинность; аутентификация происходит при извлечении. Для конфиденциальных данных используйте файл/стандартный ввод, не аргументы командной строки.

## Ограничения и архитектура

| Модуль | Ответственность |
|---|---|
| envelope.py | Двоичная сериализация, длины, версионирование, отпечаток ключа |
| carrier.py | Ограничение декодера, ёмкость RGB, сохранение альфа-канала |
| keys.py | RSA-ключи и парольная защита |
| storage.py | Атомарная запись и отказ от перезаписи по умолчанию |
| core.py / cli.py | Библиотечный API и консольный интерфейс |

Один бит на RGB-канал. Для RSA-3072 накладные расходы 455 байт. Размер изображения до 64 MiB и 12 млн пикселей, контейнер до 8 MiB, фактическую ёмкость показывает `capacity`. Вход PNG/JPEG/BMP/однокадровый WebP, выход RGB/RGBA PNG. Старые контейнеры v1 от stegacrypt 2.x читаются; формат 1.x не поддерживается.

## Разработка

```sh
python -m pip install -e ".[dev]"
ruff check src tests benchmarks
python -m unittest discover -s tests -v
python -m build
```

CI проверяет Windows, Linux, macOS, сохранение байтов, некорректный ключ, подмену данных, ограничения ресурсов и атомарный вывод. [Формат](docs/FORMAT.md) · [Безопасность](docs/SECURITY.md) · [GPL-3.0](LICENSE).

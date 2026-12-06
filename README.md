# networking-solutions

Решения домашних заданий курса «Компьютерные сети» (hw1–hw4): HTTP-клиент для получения секретного ключа, итеративный DNS-сервер, сканер TCP/UDP-портов и traceroute.

## Общие требования

- **Python 3.10+** (в коде используются аннотации вида `str | dict`; проверялось на 3.11).
- **.NET 9 SDK** — только для hw3.
- Виртуальное окружение и зависимости:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install requests beautifulsoup4 diskcache==5.6.3 scapy
# либо точечно:
#   python -m pip install -r hw2/requirements.txt   # diskcache
#   python -m pip install requests beautifulsoup4   # hw1
#   python -m pip install scapy                     # hw4
```

Корневого `requirements.txt` в репозитории нет; у hw2 есть свой `hw2/requirements.txt`.

- **Root / sudo** нужен для **hw4** (scapy, raw-сокеты). Запускайте интерпретатор из venv напрямую, иначе sudo не увидит пакеты:

```bash
sudo .venv/bin/python hw4/traceroute.py ...
```

hw1–hw3 от root не зависят. DNS-сервер hw2 слушает порт **8001** (не 53), sudo не требуется.

## Оглавление

- [hw1 — секретный ключ с hw1.alexbers.com](#hw1--секретный-ключ-с-hw1alexberscom)
- [hw2 — итеративный DNS-сервер](#hw2--итеративный-dns-сервер)
- [hw3 — сканер TCP/UDP портов](#hw3--сканер-tcpudp-портов)
- [hw4 — traceroute](#hw4--traceroute)
- [Структура репозитория](#структура-репозитория)

---

## hw1 — секретный ключ с hw1.alexbers.com

Условие: [https://alexbers.com/net/hw1.txt](https://alexbers.com/net/hw1.txt)

Нужно пройти цепочку указаний на сайте `http://hw1.alexbers.com/` и получить свой секретный ключ. Сайт требует cookie `user` с личным токеном.

### Язык и зависимости

Python. Пакеты: `requests`, `beautifulsoup4` (в репозитории не зафиксированы в `requirements.txt`).

```bash
source .venv/bin/activate
python -m pip install requests beautifulsoup4
export HW1_TOKEN=ваш_токен   # не коммитьте значение
```

В `hw1/low_level.py` cookie `user` задаётся в `BaseSiteClient.BASE_COOKIE`. Подставьте туда значение `HW1_TOKEN` (сейчас в коде стоит плейсхолдер `"TOKEN"`).

### Код

| Файл | Роль |
|------|------|
| `hw1/low_level.py` | Точка входа: клиент на `requests`, цикл решения |
| `hw1/parser.py` | `TaskParser` — разбор HTML-страницы задания |
| `hw1/datatypes.py` | dataclass `Task` (method, path, headers, cookies, data, files, params) |

**Алгоритм:** стартовый `GET /` → в ответе ищется строка «Секретный ключ» → если нет, `TaskParser` читает следующий шаг (метод, путь, таблицы cookies/заголовков/данных формы/параметров/файлов) → новый запрос через `session.request(...)` с `data` / `files` / `params` / `headers` / `cookies` → цикл повторяется, пока ключ не найден, затем печать `Секретный ключ: ...`.

Поддерживаются GET, простые POST и загрузка файлов через библиотеку `requests`. Имя файла `low_level.py` не означает работу на уровне сокетов.

### Запуск

Аргументов CLI нет (нет `argparse`).

```bash
cd hw1
python low_level.py
```

Запускать нужно из каталога `hw1` (импорты `datatypes`, `parser` относительные).

### Примеры

```bash
export HW1_TOKEN=ваш_токен
cd hw1
python low_level.py
```

Пример формата вывода:

```text
Текущий шаг -> 1
Текущий шаг -> 2
...
Секретный ключ: <значение>
```

### Тесты

Отдельных тестов нет.

### Ограничения

- Зависимости hw1 не перечислены в файле requirements.
- Токен не должен попадать в git.

---

## hw2 — итеративный DNS-сервер

Условие: [https://alexbers.com/net/hw2.txt](https://alexbers.com/net/hw2.txt)

Итеративный DNS-сервер: от корневых серверов вниз по делегированию до ответа. DNS-пакеты собираются и разбираются вручную (`struct`, без готовых DNS-библиотек).

### Язык и зависимости

Python. Зависимость: `diskcache==5.6.3`.

```bash
source .venv/bin/activate
python -m pip install -r hw2/requirements.txt
```

### Код

| Файл | Роль |
|------|------|
| `hw2/dns-server.py` | Точка входа: TCP-сервер `127.0.0.1:8001`, кеш, `.multiply.` |
| `hw2/dns_resolver.py` | Итеративный обход от корневых NS (исходящие запросы тоже по TCP/53) |
| `hw2/dns_packet_builder.py` | Сборка DNS-пакетов (header/question/answer, A/AAAA/NS/MX/TXT) |
| `hw2/parser.py` | Разбор DNS-сообщений + `parse_mult_question` |
| `hw2/test.py` | Ручной скрипт проверки UDP-запросов к публичным DNS (не pytest) |
| `hw2/requirements.txt` | `diskcache==5.6.3` |

### Запуск

Жёстко прошито: `HOST, PORT = "127.0.0.1", 8001`. CLI-опций нет.

```bash
cd hw2
python dns-server.py
```

Рабочая директория важна: `Cache("cache")` создаёт каталог `./cache` относительно CWD. Запускайте из `hw2`, тогда кеш будет в `hw2/cache/`.

Сброс кеша: остановить сервер и удалить каталог кеша, например `rm -rf hw2/cache`.

Проверка (сервер говорит только **TCP**, поэтому нужен `+tcp`):

```bash
dig @127.0.0.1 -p 8001 +tcp ya.ru
dig @127.0.0.1 -p 8001 +tcp ya.ru AAAA
dig @127.0.0.1 -p 8001 +tcp ya.ru MX
dig @127.0.0.1 -p 8001 +tcp ya.ru NS
dig @127.0.0.1 -p 8001 +tcp 2.22.multiply.test.com
# ожидается A 127.0.0.44  (2*22 % 256 = 44)
```

### Примеры

```bash
cd hw2
python dns-server.py
# в другом терминале:
dig @127.0.0.1 -p 8001 +tcp example.com
```

Пример формата консоли сервера:

```text
TCP запущен
Получен запрос от <socket ...>
Ответ пользователю отправлен
```

### Что сделано

- Ручная сборка и разбор DNS (`dns_packet_builder.py`, `parser.py`).
- Итеративный резолв от корневых NS (`dns_resolver.py`); исходящие запросы по TCP/53.
- TCP-сервер на `127.0.0.1:8001` (`dns-server.py`).
- Дисковый кеш ответов с TTL (`diskcache`), переживает перезапуск.
- Типы записей: A, AAAA, NS, MX, TXT.
- Спецслучай `.multiply.`: ответ `127.0.0.X`, где X — произведение чисел до `multiply` по модулю 256.

### Тесты

`hw2/test.py` — не юнит-тесты сервера, а скрипт, который шлёт UDP-запросы к root/Google/Cloudflare для `www.example.com` и печатает отчёт. Нужна сеть:

```bash
cd hw2
python test.py
```

pytest не используется.

### Ограничения

- Слушает только TCP; обычный `dig` без `+tcp` не получит ответ.
- Клиенты обрабатываются последовательно (один `accept` за раз).
- Путь кеша зависит от CWD; при запуске не из `hw2` появится другой каталог `cache/`.
- Сборка AAAA в ответе через `split(':')` ломается на сжатой записи с `::`.
- В `dns_resolver.py` активны только два корневых сервера (A и B).

---

## hw3 — сканер TCP/UDP портов

Условие: [https://alexbers.com/net/hw3.txt](https://alexbers.com/net/hw3.txt)

Утилита `portscan`: сканирование TCP/UDP портов по IP, опционально время ответа и угадывание прикладного протокола (HTTP, DNS, ECHO).

### Язык и зависимости

C# / **.NET 9**, пакет `System.CommandLine` 3.0.0 (подтягивается NuGet при сборке).

```bash
dotnet build hw3/TcpUdpPortScanner/TcpUdpPortScanner.sln -c Release
```

Проект: `hw3/TcpUdpPortScanner/TcpUdpPortScanner/TcpUdpPortScanner.csproj`  
Сборка: `hw3/TcpUdpPortScanner/TcpUdpPortScanner/bin/Release/net9.0/portscan`

### Код

| Файл | Роль |
|------|------|
| `Program.cs` | CLI (System.CommandLine), разбор `tcp\|udp[/порты]` |
| `Scanner.cs` | TCP `ConnectAsync` / UDP probe, пул потоков через `SemaphoreSlim` |
| `ProtocolProbes.cs` | Зонды HTTP, DNS, ECHO |

### Запуск

```bash
dotnet run --project hw3/TcpUdpPortScanner/TcpUdpPortScanner -- [OPTIONS] IP {tcp|udp}[/порты]...

# или собранный бинарник:
hw3/TcpUdpPortScanner/TcpUdpPortScanner/bin/Release/net9.0/portscan [OPTIONS] IP {tcp|udp}[/порты]...
```

| Опция | Описание | По умолчанию |
|-------|----------|--------------|
| `--timeout` | таймаут ответа, секунды | `2` |
| `-j`, `--num-threads` | число потоков | `Environment.ProcessorCount` |
| `-v`, `--verbose` | колонка времени (мс; для UDP — `-`) | выкл. |
| `-g`, `--guess` | колонка протокола (`http`/`dns`/`echo` или `-`) | выкл. |

Формат вывода (как в коде): `TCP\|UDP PORT [TIME] [PROTOCOL]`, поля TIME/PROTOCOL добавляются только если включены `-v` / `-g`.

Синтаксис целей: `tcp/80`, `udp/3000-3100,3200`, … — как в условии. Вариант «голый» `tcp` без списка портов в текущем парсере **падает** (нет индекса после `/`).

### Примеры

```bash
dotnet run --project hw3/TcpUdpPortScanner/TcpUdpPortScanner -- 1.1.1.1 tcp/80 tcp/53
dotnet run --project hw3/TcpUdpPortScanner/TcpUdpPortScanner -- -v -g --timeout 1.5 -j 16 1.1.1.1 tcp/80,443 udp/53
```

Примеры из условия:

```bash
portscan 1.1.1.1 tcp/80 tcp/12000-12500 udp/3000-3100,3200,3300-4000
portscan 1.1.1.1 tcp udp/40000
```

Пример формата вывода:

```text
TCP 80
TCP 80 12
TCP 80 12 http
UDP 53 -
UDP 53 - dns
```

### Что сделано

- UDP-сканирование: UDP-сокет и зонды; отсутствие ICMP unreachable трактуется как открытый порт (`ScanUdp`).
- TCP через полную установку соединения (`Socket.ConnectAsync`).
- Параллелизм потоками: `SemaphoreSlim` и задача на каждый порт.
- `-v` — время ответа; `-g` — определение прикладного протокола HTTP / DNS / ECHO (`ProtocolProbes`).
- Сокеты закрываются через `using`.

### Тесты

Автотестов в проекте нет.

### Ограничения

- Парсер целей хрупкий на диапазонах `A-B` и на `tcp`/`udp` без списка портов.
- Имена протоколов в выводе в нижнем регистре (`http` / `dns` / `echo`).
- После `dotnet build` появляются `bin/` и `obj/` (в `.gitignore` их сейчас нет).

---

## hw4 — traceroute

Условие: [https://alexbers.com/net/hw4.txt](https://alexbers.com/net/hw4.txt)

Свой traceroute на scapy: зонды ICMP / TCP / UDP с увеличивающимся TTL (для IPv6 — `hlim`), опционально номер AS через whois.

### Язык и зависимости

Python + **scapy**. Нужен root.

```bash
source .venv/bin/activate
python -m pip install scapy
```

### Код

Один файл: `hw4/traceroute.py`.

- CLI: `argparse`
- Трассировка: `trace_asyns` (пакеты со всеми TTL сразу через `sr`)
- Сборка пакета: `IP`/`IPv6` + `ICMP`/`ICMPv6EchoRequest` / `TCP(flags=S)` / `UDP` (+ DNS при порте 53)
- Whois вручную: TCP-сокет на порт 43 (RFC 3912), без библиотек whois

### Запуск

```bash
sudo .venv/bin/python hw4/traceroute.py [OPTIONS] IP_ADDRESS {tcp|udp|icmp}
```

| Опция | Описание | По умолчанию |
|-------|----------|--------------|
| `-t` | таймаут ответа, с | `2.0` |
| `-p` | порт для tcp/udp | tcp → `80`, udp → `30000` (если не указан) |
| `-n` | максимум запросов (= макс. TTL/hops) | `32` (в help: не больше 255) |
| `-v` | колонка AS через whois | выкл. |

Формат вывода в коде:

```text
NUM IP TIMEms [AS]
NUM *
```

### Примеры

```bash
# ICMP
sudo .venv/bin/python hw4/traceroute.py 8.8.8.8 icmp

# TCP до HTTP
sudo .venv/bin/python hw4/traceroute.py -p 80 77.88.55.242 tcp

# UDP + AS
sudo .venv/bin/python hw4/traceroute.py -v -p 53 1.1.1.1 udp

# IPv6 (нужна рабочая IPv6, проверьте ping6)
sudo .venv/bin/python hw4/traceroute.py 2001:4860:4860::8888 icmp
```

Пример формата вывода:

```text
1 192.168.1.1 3ms
2 *
3 87.250.x.x 12ms
...
```

с `-v`:

```text
1 192.168.1.1 3ms local
2 100.64.x.x 8ms 12345
3 * 
```

### Что сделано

- Зонды ICMP, TCP (SYN) и UDP на scapy; для IPv6 — `IPv6` + `hlim` и `ICMPv6EchoRequest`.
- Трассировка пакетами сразу по всем TTL через `sr` (`trace_asyns`).
- Whois вручную по TCP :43 (без whois-библиотек):
  1. запрос к `whois.iana.org` с IP;
  2. строка `refer:` → RIR;
  3. к RIR: для ARIN — `n + IP`, иначе просто IP;
  4. поля `origin:` / `originas:` / `aut-num:`;
  5. частные адреса → `local`, иначе при сбое → `?`.

### Тесты

Отдельных тестов нет.

### Ограничения и особенности сети

- Нужен root и установленный scapy в том Python, который вызывает sudo.
- Часть роутеров не шлёт Time Exceeded или rate-limit → `*` в середине пути — нормально.
- Крупные сервисы (Яндекс, Google) часто дропают UDP на закрытые порты → UDP-трассировка до них может закончиться `*`. Удобные цели: ICMP — `8.8.8.8`; TCP — `77.88.55.242` с `-p 80`; UDP — ближайший роутер провайдера.
- Для IPv6 нужна реально работающая IPv6-связность (`ping6`).
- В вывод времени добавляется суффикс `ms`; при `-v` AS печатается в той же строке.

---

## Структура репозитория

```text
.
├── README.md
├── .gitignore
├── hw1/
│   ├── low_level.py      # точка входа
│   ├── parser.py
│   ├── datatypes.py
│   └── __init__.py
├── hw2/
│   ├── dns-server.py     # точка входа
│   ├── dns_resolver.py
│   ├── dns_packet_builder.py
│   ├── parser.py
│   ├── test.py
│   ├── requirements.txt
│   └── __init__.py
├── hw3/
│   └── TcpUdpPortScanner/
│       ├── TcpUdpPortScanner.sln
│       └── TcpUdpPortScanner/
│           ├── TcpUdpPortScanner.csproj
│           ├── Program.cs
│           ├── Scanner.cs
│           └── ProtocolProbes.cs
└── hw4/
    └── traceroute.py
```

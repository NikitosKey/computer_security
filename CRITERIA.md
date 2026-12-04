# Критерии приёмки — lab 2 (сетевые наблюдения)

Сдача очная. По каждому пункту показываю артефакт, называю точку съёма и протокол, объясняю вывод и защиту. Факт отделяю от предположения.

## Стенд

| Роль | Адрес | Где |
|---|---|---|
| Шлюз | `10.10.0.254/24` | bridge `lab2br` в VM |
| Атакующий | `10.10.0.66/24` | netns `atk` |
| Жертва | `10.10.0.10/24` | netns `vic` |

Среда: Colima VM, Ubuntu 24.04 (aarch64); `dsniff 2.4b1` (`arpspoof`), `tcpdump 4.99`, `mitmproxy 8.1.1`, Playwright Chromium, SET 8.1.3. Адреса — лабораторные RFC1918; реальные сервисы и пользователи не задействованы: `instagram.com` направляется на lab-заглушку через `--resolve`/`hosts`.

```mermaid
flowchart LR
  V[vic .10] -- "ARP: шлюз = MAC атакующего" --> A[atk .66]
  A -- "REDIRECT 443→8080" --> M[mitmdump]
  M -- "upstream" --> G["instagram.com — lab-заглушка .254:443"]
  M --> L[(MITM_POST лог)]
```

## 2.1 ARP-кеш: отравление `arpspoof`

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| MAC шлюза в кеше жертвы = MAC атакующего | `ip neigh show 10.10.0.254` на `vic`; `ip link show v-atk` на `atk` | unicast ARP-reply без аутентификации перезаписывает кеш; ping-«толчок» создаёт запрос | DAI + DHCP snooping, port security, статический ARP |
| Атакующий видит ICMP жертвы | `tcpdump -i v-atk -n icmp` | `ip_forward=1` пересылает пакеты — это MITM, а не обрыв | сегментация, arpwatch |

Команда: `colima ssh -- sudo sh private/lab02-2.1.sh` → `lladdr 92:15:dd:f7:8f:11 REACHABLE`, в `tcpdump` — ICMP жертвы.

## 2.2 Перехват TLS: `mitmproxy` + `arpspoof`

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| Сертификат жертвы подменён | `openssl s_client -servername instagram.com`: `issuer=mitmproxy`, `subject=instagram.com` | mitmproxy переиздал сертификат своим CA и терминирует TLS | контроль CA, pinning, HSTS |
| Клиент прошёл проверку без `-k` | `curl --cacert mitmproxy-ca-cert.pem` → `GET 200`, `POST 200` | модель корпоративного TLS-inspection: доверие CA = расшифровка | запрет установки сторонних CA, мониторинг egress |
| Расшифрованный POST с паролем | `MITM_POST https://instagram.com/login username=bot&password=SuperSecret123` | две TLS-сессии: жертва↔mitm, mitm↔сервер | TLS 1.3 не спасает от подмены доверия; спасает pinning |
| Техника на реальном сервере | `lab02-2.2-real.sh` → `MITM_POST https://httpbin.org/post ...` | upstream — настоящий внешний IP (`3.221.253.123:443`) | — |

Команда: `colima ssh -- sudo sh private/lab02-2.2.sh`.
Граница: приватного ключа Instagram нет — подменяется цепочка доверия; реальный сервис запросов не получает.

## 2.3 XSS на странице `instagram.com`

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| Выполнение `<script>alert(1)</script>` | `DIALOGS ['1']` из Playwright | `bio` отражается в HTML без экранирования | контекстное кодирование, CSP |
| Payload из задания | URL `/profile?bio=%3Cscript%3Ealert%281%29%3C/script%3E` | reflected XSS: данные становятся кодом | auto-escaping, `HttpOnly`, отказ от `innerHTML` |

Команда: `colima ssh -- sudo sh private/lab02-2.3.sh` → `DIALOGS ['1']`.

## 2.4 Фишинг: `setoolkit` Credential Harvester

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| SET клонировал страницу | `Credential Harvester is running on port 80` | Site Cloner переписывает `action` формы на атакующего | WebAuthn/passkeys, обучение |
| Перехваченные креды | `/opt/set/src/logs/harvester.log`: `username=victim`, `password=Hunter2!` | жертва не проверяет адрес — пароль уходит атакующему | password manager, DMARC, takedown |

Команда: `colima ssh -- sudo sh private/lab02-2.4.sh` → `harvester ready`, креды в логе.

## Минимальный набор для каждого пункта

- Схема: кто с кем говорит, через какой интерфейс, где снято.
- Время и версия инструментов.
- Наблюдение: конкретные строки/пакеты/коды ответа.
- Вывод: что подтверждено, что осталось предположением.
- Защита: что настроить и как проверить локально.

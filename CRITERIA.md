# Критерии приёмки — lab 2 (сетевые наблюдения)

Сдача очная. По каждому пункту показываю артефакт, называю точку съёма и протокол, объясняю вывод и защиту. Факт отделяю от предположения.

## Стенд

| Роль | Адрес | Где |
|---|---|---|
| Шлюз | `10.10.0.254/24` | bridge `lab2br` в VM |
| Атакующий | `10.10.0.66/24` | netns `atk` |
| Жертва | `10.10.0.10/24` | netns `vic` |

Среда: Colima VM, Ubuntu 24.04 (aarch64), `dsniff 2.4b1`, `tcpdump 4.99`, `mitmproxy 8.1.1`, `SET 8.1.3`, Playwright Chromium. Адреса — лабораторные RFC1918, реальные пользователи и сервисы не задействованы.

```mermaid
flowchart LR
  V[vic 10.10.0.10] -- ARP: gateway is-at attacker --> A[atk 10.10.0.66]
  A -- forwarded traffic --> G[gateway 10.10.0.254]
  A -. tcpdump / mitmproxy .-> A
  V -- HTTPS POST --> A
  A -- decrypted POST --> G
```

## 2.1 ARP-кеш: отравление `arpspoof`

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| MAC шлюза в кеше жертвы равен MAC атакующего | `ip neigh show 10.10.0.254` на `vic`; `ip link show v-atk` на `atk` | `arpspoof` шлёт поддельные ARP-reply без аутентификации; жертва перезаписывает кеш | Dynamic ARP Inspection, port security, DHCP snooping, статический ARP для шлюза |
| Атакующий видит чужой ICMP | `tcpdump -i v-atk -n icmp` на `atk` | включён `ip_forward`, поэтому трафик идёт через `atk` | сегментация, шифрование, мониторинг ARP-аномалий |

Команда: `sudo sh private/lab02-2.1.sh`
Ожидаемо: `10.10.0.254 ... lladdr <MAC v-atk> REACHABLE`, в `tcpdump` — `IP 10.10.0.10 > 10.10.0.254: ICMP echo request`.

## 2.2 Перехват TLS: `mitmproxy` + `arpspoof`

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| Расшифрованный POST с логином и паролем | `MITM_POST ... username=bot&password=SuperSecret123` в `/tmp/lab2-mitm-post.log` | ARP-spoof заводит трафик в `atk`; `iptables REDIRECT 443→8080`; `mitmdump` терминирует TLS своим сертификатом | HSTS, certificate pinning, TLS 1.3, запрет `-k`/`verify=False` в клиентах |
| Клиент принял подменённый сертификат | `curl -k --resolve instagram.local:443:10.10.0.254` | без доверия к CA mitmproxy расшифровки не будет; поэтому демо на локальном клоне | контроль доверенных CA на хостах, мониторинг egress, DAI |

Команда: `sudo sh private/lab02-2.2.sh`
Ожидаемо: сайт отвечает `Welcome, bot`, затем в логе mitm — расшифрованный POST.

Ограничение: реальный Instagram без доверия клиента к CA mitmproxy не расшифровать. Это не недостаток стенда, а свойство TLS; демонстрация показывает, почему MITM работает только при подмене доверия.

## 2.3 XSS на странице Instagram-клона

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| Выполнение `<script>alert(1)</script>` | `DIALOGS ['1']` из Playwright | параметр `bio` выводится в HTML без экранирования (reflected XSS) | контекстное кодирование вывода, CSP, auto-escaping шаблонизатора |
| Payload из задания | URL `/profile?bio=%3Cscript%3Ealert%281%29%3C/script%3E` | браузер интерпретирует данные как код | `HttpOnly`, валидация входа, отказ от `innerHTML` |

Команда: `sudo sh private/lab02-2.3.sh`
Ожидаемо: `DIALOGS ['1']`, `BODY Instagram clone`.

## 2.4 Фишинг: `setoolkit` Credential Harvester

| Что показать | Чем доказать | Что объяснить | Защита |
|---|---|---|---|
| SET клонировал локальную страницу входа | `Credential Harvester is running on port 80` | Site Cloner копирует HTML и переписывает `action` формы на `http://10.10.0.66` | phishing-resistant MFA (WebAuthn), обучение, проверка домена |
| Перехваченные креды | `username=victim`, `password=Hunter2!` в `/opt/set/src/logs/harvester.log` | жертва отправляет форму на сервер атакующего; SET логирует POST | password manager, MFA, email-аутентификация, takedown-процесс |

Команда: `sudo sh private/lab02-2.4.sh`
Ожидаемо: `harvester ready`, `GET 200`, в логе — `username=victim` и `password=Hunter2!`.

## Минимальный набор для каждого пункта

- Схема: кто с кем говорит, через какой интерфейс, где снято.
- Время и версия инструментов.
- Обезличенные адреса/идентификаторы, если они не нужны для вывода.
- Наблюдение: конкретные строки/пакеты/коды ответа.
- Вывод: что подтверждено, что осталось предположением.
- Защита: что настроить и как проверить локально.

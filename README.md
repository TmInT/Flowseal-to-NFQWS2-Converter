# F2N — Flowseal → NFQWS 2 Converter Keenetic/Netcraze

Конвертер профилей [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
(`.bat`) в каноничный конфиг [nfqws2-keenetic](https://github.com/nfqws/nfqws2-keenetic).

## Страница релиза

[Последняя версия](https://github.com/TmInT/Flowseal-to-NFQWS2-Converter/releases/latest)

## Краткий гайд по использованию

1. Выберите путь к `zapret-discord-youtube`
2. Выберите стратегию
3. Нажмите на кнопку "Конвертировать"
4. Введите свой пароль для доступа к Entware по SSH
5. При необходимости выберите «Увеличить окно перехвата» (120 / 200 / 300 / 400 пакетов или
   своё значение) — необязательно, см. «Окно перехвата» ниже
6. Нажмите на кнопку "Установить на роутер"

<img width="1006" height="650" alt="F2N-1" src="https://github.com/user-attachments/assets/52590c25-0b52-46cc-a3c4-717c68e54084" />

После нажатия на кнопку "Установить на роутер" будет контрольный вопрос

<img width="1006" height="773" alt="F2N_Guide_2" src="https://github.com/user-attachments/assets/dc3b4a6a-ea31-4379-bce2-6c1ad78da1e2" />

По завершению процесса будет выведен результат

<img width="1006" height="773" alt="F2N_Guide_3" src="https://github.com/user-attachments/assets/4bd65142-0bcc-4949-8bdd-44f50ad077dc" />

## Философия

- **Списки остаются как задумано в NFQWS 2**: домены Flowseal сливаются в штатные
  `user.list` / `exclude.list` / `ipset.list` / `ipset_exclude.list`, отдельные
  `list-general.txt`/`list-google.txt` на роутере не создаются.
- **Автохостлист не теряется**: блок `MODE_*` и `NFQWS_EXTRA_ARGS="$MODE_AUTO"`
  сохраняются, главный TCP/QUIC-профили наследуют `user.list` + `auto.list`
  (`--hostlist-auto` + `--hostlist-auto-debug` — логирование проблемных подключений).
- **Профили раскладываются по штатным слотам**: главный TCP → `NFQWS_ARGS`,
  главный QUIC → `NFQWS_ARGS_QUIC`, спец-UDP → `NFQWS_ARGS_UDP`,
  спец-профили → `NFQWS_ARGS_CUSTOM` (инлайн-домены), ipset-профили с той же
  стратегией сворачиваются в `NFQWS_ARGS_IPSET`.
- **Blob'ы инлайнятся hex'ом** в `NFQWS_BASE_ARGS` (`--blob=name:0x…`): конфиг
  самодостаточен, для установки на роутер не нужны отдельные файлы.
- **Установка — только по вашей команде**: CLI сохраняет каталог с файлами, отчётом
  и манифестом; GUI ставит по SSH (Entware): бэкап → конфиг → дополнение списков →
  restart → статус, при сбое — автооткат.

## Использование

```
f2n <папка-flowseal> <профиль.bat> [-o каталог] [-iface eth3] [-gf disabled|tcp|udp|all] [-zapret 1|2] [-ytws режим] [-strict] [-dry-run]
f2n <папка-flowseal> <профиль.bat> -ssh-deploy [-ssh-window 120|200|300|400|N]    установка на роутер по SSH
f2n -ssh-window N                                                                  только смена окна перехвата
```

- `-gf disabled` (по умолчанию) — игровые профили пропускаются, порты 1024-65535
  не добавляются в очереди (меньше нагрузки на роутер).
- `-zapret 1|2` — версия Zapret в папке: 1 = winws.exe (zapret-discord-youtube 1.x),
  2 = winws2.exe (2.0). По умолчанию определяется по самому батнику; явное указание
  проверяется и при несовпадении даёт ошибку с подсказкой.
- `-ytws disabled|ws-fake|ws-disorder|ws-disorder2` — режим «YouTube WS» (только
  Zapret 2.0; по умолчанию `ws-disorder`, как в service.bat Flowseal): профиль
  GooglevideoWS с wssize для загрузки видео — чинит подвисания ценой части скорости.
  Масштаб окна — `wsize=1:scale=6` вместо `scale=1` у Flowseal: на роутере ACKи клиента
  перестают попадать в nfqws2, как только соединение уходит в сетевой ускоритель
  (Keenetic ppe) или выходит за окно перехвата, и с `scale=1` googlevideo режется
  до ~45 КБ/с. Если YouTube и без WS грузится на полной скорости — ставьте `disabled`.
- `-ytws-exact` — wssize-профиль дословно как у Flowseal (`wsize=1:scale=1`); требует
  выключенного ускорителя роутера (`no ppe`) и полного перехвата ACK.
- Версия Flowseal и профиль «YouTube WS» берутся из `service.bat` выбранной папки:
  что Flowseal задала для своей версии, то и переносится (оба варианта профиля -
  с `wssize_compensate` из 2.0.0 и с `wssize_fixer` из более поздних сборок).
  Проверенная версия - 2.0.0; с другой версией конвертер предупредит в отчёте
  (в `-strict` - ошибка): обновите конвертер и сверьте результат.
- Перед установкой на роутер (GUI и `-ssh-deploy`) конвертер сверяет Lua-функции
  стратегии с библиотеками zapret2 на роутере. Профиль с `wssize_fixer` требует
  пакет nfqws2-keenetic 1.5.4 или новее; на старом пакете установка останавливается
  с подсказкой, на роутере ничего не меняется.
- При подключении к роутеру (установка и кнопка «Проверить») конвертер проверяет
  базовые домены Discord и YouTube в списках роутера: Discord - `discord.com`,
  `discord.gg`, `discordapp.com`, `discordapp.net`, `discord.media`,
  `cloudflare-ech.com`; YouTube - `youtube.com`, `youtu.be`, `googlevideo.com`,
  `ytimg.com`, `ggpht.com`, `googleusercontent.com` (все они есть в штатном
  `user.list` пакета). Домен в `exclude.list` - с ним сервис может не работать: так,
  с `cloudflare-ech.com` в исключениях Discord не загружает аватары, вложения и превью
  (клиент ходит к CDN с шифрованным именем сервера, а исключённые домены идут без
  обхода). Домена нет ни в `user.list`, ни в `auto.list`, и его не закрывает профиль
  стратегии - обход по имени к нему не применяется, пока автохостлист не добавит его
  сам. О каждом таком случае выводится предупреждение с подсказкой (убрать строку из
  исключений или добавить домены в `user.list`); в `-strict` установка останавливается.
  После установки с предупреждениями строка состояния в GUI жёлтая («Установлено, но есть
  предупреждения»), журнал открыт на них. Списки конвертер при этом не меняет.
- `-ssh-window N` — окно перехвата пакетов при установке по SSH (см. «Окно перехвата»).
- `-dry-run` — показать конфиг в stdout, ничего не писать.
- `-strict` — любое предупреждение = ошибка.

## Две версии Zapret (1.x и 2.0)

С версии 2.0 Flowseal перешёл на ядро zapret2 (winws2.exe): стратегии написаны
в нативном синтаксисе nfqws2 (`--lua-desync`, `--payload`, `--template/--import`,
именованные блобы `lua/blobs.lua`). В GUI (раздел 1) и CLI (`-zapret`) выбирается
версия источника; при выборе стратегии она определяется автоматически и проверяется
при конвертации.

- **Zapret 1.x** — полный перевод winws → nfqws2 (см. «Что переводится»).
- **Zapret 2.0** — перенос как есть (pass-through): цепочки инстансов сохраняют
  порядок (`--payload`/`--in-range`/`--out-range` — позиционные), шаблоны
  `--template/--import` разворачиваются при конвертации, блобы инлайнятся hex'ом
  (blobs.lua на роутере не нужен), lua-файлы Flowseal (`wssize-*.lua`,
  `quic-upgrade.lua`) встраиваются hex-строками, `--wf-*` (WinDivert) вычищаются.
  Режим YouTube WS (по умолчанию включён, как у Flowseal) — в GUI и `-ytws`.
  Определения профиля и режимов (`%YoutubeWSOptions%`, `%YoutubeWSProfile%`)
  читаются из `service.bat` папки Flowseal.
  Все 24 пресета 2.0 конвертируются без предупреждений (`TestAllPresetsV2WithoutLoss`).

## Что переводится

Все 22 пресета Flowseal 1.10.4 конвертируются без единого предупреждения
(тест `TestAllPresetsConvertWithoutLoss`). Правила соответствия сверены с исходниками
zapret (winws) и Lua-библиотеками zapret2:

- `fake` (все `--dpi-desync-fake-*`, встроенные фейки winws, `!`, `fake-tls-mod`), `syndata`,
  `split2`/`multisplit`, `disorder2`/`multidisorder`, `split`/`fakedsplit`,
  `disorder`/`fakeddisorder` (с `fakedsplit-mod`), `hostfakesplit` (включая `altorder=1` —
  встраивается Lua-функцией в конфиг), `ipfrag2`, `udplen`, `rst`;
- fooling `ts`/`badseq`/`md5sig`/`badsum`/`datanoack`, `--dpi-desync-ttl`,
  `tcp-flags-set/unset`, `repeats`, `cutoff`/`start` → `--out-range`, `ip-id`,
  `any-protocol`, `--filter-tcp/udp/l7/l3`, `--hostlist*`, `--ipset*`;
- GameFilter (отключаемый), агрегация `--wf-tcp/--wf-udp` в `TCP_PORTS/UDP_PORTS`.

Смысл сохраняется, а не только имена: позиция разреза передаётся как есть (числовые
позиции в winws и nfqws2 означают одно и то же), fooling искажает только фейки,
реальные сегменты уходят без изменений, `cutoff` стоит перед инстансами профиля.

Не переводится (даёт предупреждение, в `-strict` — ошибку): `--dpi-desync-autottl`,
`--wsize`/`--wssize`, `--dup*`, `--orig-*`, режимы `synack`, `hopbyhop`, `destopt`,
`ipfrag1`, `tamper`, `ip-id=seqgroup`. В пресетах Flowseal их нет.

## Тест стратегий (GUI, раздел 5)

Как «Run Tests» в service.bat у Flowseal, только на роутере: каждая выбранная
стратегия по очереди ставится на роутер и проверяется с этого ПК — Discord, YouTube,
Google (HTTP, TLS 1.2, TLS 1.3, ping) и набор dpi-checkers (заморозка после 16–20 КБ).
Итог = 70% цели + 30% DPI; базовый замер с остановленным nfqws2 показывает, что
заблокировано без обхода и что стратегия ломает. По окончании прежний конфиг и списки
возвращаются на место; если сессия оборвалась — следующая предложит восстановить.

## Окно перехвата (GUI — раздел 2, CLI — `-ssh-window`)

NFQWS2 на роутере пропускает через обход только первые N пакетов каждого TCP-соединения
(штатно 64 — `MAX_PKT_OUT_TCP` в init-скрипте); у Flowseal на ПК такого ограничения нет.
Большее окно ближе к работе на ПК и помогает там, где провайдер проверяет соединение ещё раз
после установки.

В GUI это строка «Увеличить окно перехвата»: «не менять» (по умолчанию), 120 / 200 / 300 / 400
пакетов или «свой вариант» (целое число от 1 до 1000). Выбранное значение применяется при
каждой установке на роутер — обеими кнопками — и вступает в силу тем же перезапуском службы,
что и новый конфиг. После обновления пакета nfqws2-keenetic настройка сбрасывается на 64,
поэтому достаточно установить стратегию заново. Кнопка «Проверить» показывает текущее
значение; вернуть штатное — «свой вариант» → 64.

В командной строке: `f2n <папка> <профиль.bat> -ssh-deploy -ssh-window 200` — окно ставится
перед рестартом службы; `f2n -ssh-window 200` — только смена окна с перезапуском службы.

## Сборка

```
go build -o f2n.exe .
go test ./...
```

Тестовые фикстуры: `testdata/flowseal/` (пресеты 1.10.4 из репозитория Flowseal),
`testdata/flowseal2/` (пресеты 2.0.0: стратегии, блобы, списки, lua),
`testdata/zapret2-lua/` (Lua-библиотеки zapret2 v1.0.9, пакет nfqws2-keenetic 1.5.4+;
на них сгенерированные инстансы прогоняются в настоящей Lua VM),
`testdata/flowseal-service/` (service.bat релиза 2.0.0 и сборки с `wssize_fixer`).

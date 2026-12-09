# Проверки sticky-балансировки

Это воспроизводимый локальный протокол приёмки, **не подтверждение выкладки на VPS**.
Локальные проверки и повторные независимые ревью runtime/SSH и
model/controller/API завершены без блокирующих замечаний. Обновление рабочей
панели выполнять отдельно: с бэкапом и откатом, затем проверять один существующий
тестовый аккаунт на фактических туннелях сервера.

## Команды

Из корня репозитория в проверенном окружении:

```bash
export PATH="$HOME/soft/go/bin:$HOME/soft/xray:$PATH"
export GOPATH="$HOME/soft/gopath"

REVHUB_XRAY_E2E=1 REVHUB_XRAY_E2E_NO_FAILOVER=0 \
  go test -race -count=1 -timeout 180s ./...
go vet ./...
git diff --check

# Нельзя пропускать build: verify может использовать старый ./revhub.
# Для переносимой Linux-сборки не связываться с glibc рабочей машины.
CGO_ENABLED=0 make build
./revhub version
file ./revhub  # ожидается statically linked
```

Для `make verify` нужны geo-файлы по пути из `env.XRAY_LOCATION_ASSET` конфигурации.
В локальном стенде используется дополнительный test-only `-c` с переопределением
каталога assets; производственный генератор и `/usr/local/etc/xray` ради теста
не менялись.

## Подтверждённые сценарии

| Сценарий | Проверяемый результат |
|---|---|
| Старый и новый бинарь, балансировщик не выбран | 4 Xray JSON, 7 подписок и 7 клиентских WG-конфигов побайтово одинаковы |
| Реальный браузер, изолированное demo | 7 постоянных назначений 4/3; после перезапуска панели те же homes и клиентские данные |
| `--apply off`, все результаты skipped | Нейтральное «Применение пропущено», не зелёный успех |
| Первая активация поверх legacy | Нетегированные старые правила, без probes/runtime → работающий pool без смены PID и ключей |
| Два аккаунта, у каждого VLESS и userspace-WG | Четыре HTTP-пути: A/A и B/B |
| Остановка процесса exit A, origin A остаётся жив | До контроллера оба пути A отказывают; после трёх проверок R/R и B/B |
| Заранее открытый HTTP-stream B | Завершается после отказа A и горячей замены правил |
| Восстановление A | Группа остаётся на R, без автоматического возврата |
| Аварийное завершение helper после настоящего `adrules` | Журнал восстанавливается, Xray PID прежний; unknown/foreign state не перезаписывается |
| Неудачный reconcile при смене probe-портов | Старые порты не интерпретируются как новые туннели, здоровье unknown и повтор в очереди |
| Ручной возврат после последнего неуспеха | Backend и UI отказывают, несмотря на debounced healthy |
| Panel TCP/IPv6/wildcard и infra/DNS | Нет коллизии probe с панелью; probe-правило не перехватывается infra-исключениями |
| Обновление панели и rollback в песочнице | Бэкап до stop, проверка health, возврат старого бинаря/state без lifecycle-команд Xray |
| Неуспешный hot rollback / невозможность stop панели | Не устанавливается старое состояние поверх неизвестного live routing |
| Pending journal при неизменном файле | Не обходится recovery только из-за совпадения байтов |
| Успешный Apply другого поколения, ABA и окно Health→Patch | Старые samples не разрешают переключение или ручной возврат; unknown и повтор |
| Endpoint меняется без ConfigRevision bump | Монотонное RAM-поколение меняется, старое здоровье отвергается |
| Runtime-статусы, имена отображения узла/пула и собственные Overrides | Не запускают лишние reconcile/перебалансировку |

## Отдельные сквозные команды

```bash
REVHUB_XRAY_E2E=1 REVHUB_XRAY_E2E_NO_FAILOVER=0 \
  go test -race -count=3 \
  -run '^TestE2EXray(LegacyFirstBalancerActivation|StickyVLESSAndUserspaceWireGuardFailover)$' \
  -timeout 120s ./internal/balancing

go test -race -count=1 -v \
  -run '^TestRealXray(Recovers|Journal)' ./internal/xrayroute

go test -race -count=1 -run '^TestReview' \
  ./internal/gen ./internal/balancing ./internal/api

go test -count=1 -v cmd/revhub/update_panel_safe_test.go
```

Отрицательный контроль должен завершаться с ошибкой, а не подменять проверку:

```bash
REVHUB_XRAY_E2E=1 REVHUB_XRAY_E2E_NO_FAILOVER=1 \
  go test -count=1 \
  -run '^TestE2EXrayStickyVLESSAndUserspaceWireGuardFailover$' \
  -timeout 120s ./internal/balancing
```

## Границы доказательства

Проверенный Xray: **26.11.9**. Реальная передача выполнена без root через
клиентский userspace-WG и межузловые VLESS-туннели. Логическое назначение —
non-loopback IP этого хоста; реальные сокеты и HTTP origins остаются loopback.
Redirect/finalRules изменены только в тестовых exit-конфигах. Внешняя сеть не нужна.

Это не доказывает межузловой ядерный WireGuard, WAN, конкретный VPN-клиент с
Mux/Vision, реальный systemd/sudo или работу конкретного VPS. Script-update
проверяется с подставным `systemctl`; это нельзя выдавать за серверную выкладку.
После локальной приёмки нужна осторожная проверка отдельного существующего
аккаунта на целевом сервере, с бэкапом и готовой командой отката.

## Дополнительная проверка удалённого применения

Два дефекта, найденные отдельным ревью, исправлены и перепроверены настоящим
транспортом. Это не заменяет итоговое ревью всего изменения.

1. `Client.Upload` передаёт большой бинарь через SSH stdin, а не base64 внутри
   exec-команды. Проверены настоящий собранный helper, совпадение размера/SHA-256,
   права, атомарная запись и ранний отказ. В зафиксированном прогоне: бинарь
   **14 947 027 байт**, максимальная exec-команда **898 байт** при лимите 8192.
2. Обычный remote Save использует `apply-routes-file --ordinary --artifacts`,
   не reinstall/bootstrap. Реальный SSH, загруженный helper и работающий Xray
   проверены для обычного/очередного сохранения, удаления последнего пула и
   отказа protected core change. Подтверждены общий lock/recovery и отсутствие
   скрытого полного fallback; неприменённые WG/DNS не выдаются за успех.

Root-only ветви дополнительно запускаются от обычного пользователя внутри
`unshare -Urn` с поднятым loopback. Нативный `go test -c` бинарь нужно запускать
из каталога соответствующего пакета: некоторые тесты используют относительный
путь сборки helper. Обычный `go test ./...` под UID 1000 эти ветви пропускает.

SSH-сервер стенда — настоящий протокол с exec-адаптером, перенаправляющим
привилегированные пути в одноразовый каталог, **не sshd/systemd/VPS**. Проверка
полного legacy-этапа использует реальный Xray validator и явно подставной
`systemctl`. Ядерный межузловой WG не проверен.

Проверка большого upload отдельно:

```bash
go test -race -v -count=1 -run '^TestUploadStreamsCompiledPanelBinary$' ./internal/sshx
```

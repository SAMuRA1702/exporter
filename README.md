# LinMove

LinMove — настольная утилита (Tauri v2 + React + Rust) для переноса пользовательских данных, настроек рабочего окружения, списков Flatpak и разрешённых системных параметров между Linux-машинами по локальной сети с транзакционным откатом.

*Seamless LAN Linux-to-Linux migration utility with allowlisted Polkit elevation, offline queue resumption, and headless TTY rollback.*

## Системные зависимости для сборки

- Rust / Cargo (`edition = 2021`) и Node.js / npm
- Debian / Ubuntu:
  - `build-essential`, `pkg-config`, `libssl-dev`
  - `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`
  - `libxml2-utils` (`xmllint` для проверки Polkit policy)
  - `patchelf`, `fuse3` / `libfuse2t64` (для AppImage)
  - `rpm` (`rpmbuild`, опционально — для сборки `.rpm`)

## Разработка, тестирование и проверка

```bash
# Запуск в режиме разработки (Vite + Tauri)
npm run tauri dev

# Полный цикл проверки (fmt, clippy, cargo test, xmllint, vitest, vite build, headless TTY smoke test)
./scripts/verify-all.sh
```

Отдельные команды:

```bash
cargo test --workspace
npm test -- --run
npm run build
```

## Сборка пакетов (`.deb`, `.rpm`, `AppImage`)

```bash
# Все настроенные форматы (если установлен rpmbuild)
npm run tauri build

# На Debian/Ubuntu без rpmbuild
npm run tauri build -- --bundles deb,appimage
```

Артефакты сохраняются в `target/release/bundle/`.

Перед бандлингом `beforeBuildCommand` автоматически собирает фронтенд (`npm run build`) и привилегированный helper (`cargo build --release -p linmove-helper`):

- В `.deb` и `.rpm` дополнительно устанавливаются:
  - `/usr/libexec/linmove-helper` (`0755`, владелец `root`)
  - `/usr/share/polkit-1/actions/org.linmove.helper.policy`
- В `AppImage` `linmove-helper` и политика Polkit не включаются: приложение работает без предположения о наличии `pkexec` и формирует скрипты применения/отката для ручного запуска.

Проверка содержимого `.deb`:

```bash
dpkg-deb -c target/release/bundle/deb/*.deb | grep -E "linmove|policy"
```

## Аварийный откат из TTY (без GUI)

Подкоманда `rollback` разбирается до инициализации GTK/WebKit и работает без `DISPLAY` / `WAYLAND_DISPLAY`:

```bash
# Список доступных журналов отката ($XDG_STATE_HOME/linmove или ~/.local/state/linmove)
linmove rollback --list

# Проверка плана отката без изменения файлов
linmove rollback --session <SESSION_ID> --dry-run

# Выполнение отката (пользовательский слой + sudo /usr/libexec/linmove-helper --rollback <SESSION_ID>)
linmove rollback --session <SESSION_ID>
```

Для запуска из `AppImage` LinMove сохраняет скрипт отката `~/linmove-rollback.sh`, который можно выполнить вручную из терминала или TTY.

## Возобновление отложенных онлайн-задач

Если миграция выполнялась без доступа в интернет, установка Flatpak и системные онлайн-операции сохраняются в очередь:

```bash
# Список отложенных сессий
linmove resume-online --list

# Продолжение выполнения для выбранной сессии
linmove resume-online --session <SESSION_ID>
```

# Duplicate Finder

Finds duplicate files by size and SHA-256. Web interface on localhost.

**Two implementations:** Python (`python/`) and a Rust single-exe with no dependencies (`rust/`, see Releases).

## Features
- recursive folder scanning with a minimum-size filter;
- two-pass search: size → hash (fast on large folders);
- duplicate groups with total "wasted space"; the original is marked and protected from deletion;
- deletes only the marked copies, with confirmation;
- **auto-shutdown**: close the tab and the process exits after ~15 seconds;
- the Rust version adds folder selection via the "Browse" button (standard Windows dialog) and runs with no console window.

## Run
- **Python**: `Запуск.bat` or double-click `python/duplicate_finder.py` → http://localhost:5030 (pure Python, no dependencies).
- **Rust**: download `duplicate_finder.exe` from Releases and double-click it → http://localhost:5033.

## Build (Rust)
```powershell
cd rust
cargo build --release --target x86_64-pc-windows-gnu
```

---

# Duplicate Finder

Поиск дублей файлов по размеру и SHA-256. Веб-интерфейс на localhost.

**Две реализации:** Python (`python/`) и Rust — один `.exe` без зависимостей (`rust/`, см. Releases).

## Возможности
- рекурсивное сканирование папки, фильтр по минимальному размеру;
- двухпроходный поиск: размер → хеш (быстро на больших папках);
- группы дублей с суммарным «зря занято», оригинал помечен и защищён от удаления;
- удаление только отмеченных копий, с подтверждением;
- **автовыключение**: закрыли вкладку — процесс завершается через ~15 секунд;
- Rust-версия дополнительно: выбор папки кнопкой «Обзор» (стандартный диалог Windows), работа без консоли.

## Запуск
- **Python**: `Запуск.bat` или двойной клик по `python/duplicate_finder.py` → http://localhost:5030 (чистый Python, без зависимостей).
- **Rust**: скачайте `duplicate_finder.exe` из Releases и запустите → http://localhost:5033.

## Сборка (Rust)
```powershell
cd rust
cargo build --release --target x86_64-pc-windows-gnu
```

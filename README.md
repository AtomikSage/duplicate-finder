# Duplicate Finder

Finds duplicate files by size and SHA-256. Web interface on localhost, pure Python with no dependencies.

## Features
- recursive folder scanning with a minimum-size filter;
- two-pass search: size → hash (fast on large folders);
- duplicate groups with total "wasted space"; the original is marked and protected from deletion;
- deletes only the marked copies, with confirmation;
- **auto-shutdown**: close the tab and the process exits after ~15 seconds.

## Run
`Запуск.bat` or double-click `duplicate_finder.py` → http://localhost:5030.

---

# Duplicate Finder

Поиск дублей файлов по размеру и SHA-256. Веб-интерфейс на localhost, чистый Python без зависимостей.

## Возможности
- рекурсивное сканирование папки, фильтр по минимальному размеру;
- двухпроходный поиск: размер → хеш (быстро на больших папках);
- группы дублей с суммарным «зря занято», оригинал помечен и защищён от удаления;
- удаление только отмеченных копий, с подтверждением;
- **автовыключение**: закрыли вкладку — процесс завершается через ~15 секунд.

## Запуск
`Запуск.bat` или двойной клик по `duplicate_finder.py` → http://localhost:5030.
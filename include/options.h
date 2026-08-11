#pragma once
#include <string>

namespace scanner {

// Уровень глубины скана: 1 — максимально быстрый (минимум проверок),
// 5 — максимально полный (проверяется буквально всё, что умеет каждая стадия).
// См. apply_level_preset() в options.cpp за точными значениями каждого уровня.
struct ScanOptions {
    int level = 3;                   // 1..5, дефолт — сбалансированный уровень 3

    // ---- стадия: разведка портов ----
    std::string ports;               // "" + top_ports пуст  → топ-1000 портов (дефолт)
                                      // "" + top_ports задан → топ-N портов
                                      // задан явно            → конкретный диапазон (приоритет над top_ports)
    std::string top_ports;           // напр. "100" — используется только если ports пуст
    std::string ports_timing = "-T4"; // профиль скорости/агрессивности сканирования, задаётся пресетом уровня
    int ports_version_intensity = -1; // -1 = не задавать (дефолт), иначе 0..9
    bool ports_script_scan = false;   // дефолтные скрипты определения версий/сервисов, только на высоких уровнях
    int ports_timeout_sec = 300;

    // ---- стадия: детект уязвимостей ----
    int vuln_timeout_sec = 600;
    std::string vuln_severity = "info,low,medium,high,critical";
    // "" (пусто) = вообще без фильтра тегов = ВСЕ доступные проверки (только уровень 5, очень долго).
    // На уровнях 1-4 используется сужающийся набор тегов, см. options.cpp
    std::string vuln_tags = "cve";

    // ---- стадия: перебор путей/страниц ----
    std::string wordlist = "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt";
    int paths_threads = 50;
    int paths_depth = 1;             // 1 = без рекурсии; 2-3 = рекурсивный обход (медленнее, глубже)
    std::string paths_extensions;    // "" = без доп. расширений; иначе список через запятую
    int paths_timeout_sec = 300;

    bool skip_content_discovery = false;
    bool skip_vuln_scan = false;

    // Проверять HTTP(S) не только по разрешённому IP, но и по исходному хостнейму,
    // который ввёл пользователь (важно для virtual-hosting/WAF/CDN — запрос "в лоб"
    // по IP часто попадает в другой vhost, чем настоящий сайт). По умолчанию — оба.
    bool check_hostname_and_ip = true;

    // ---- вывод / поведение ----
    bool verbose = false;            // печатать диагностику стадий в stderr
                                      // (по умолчанию выключено — во время скана видно только таймер)
    std::string report_path = "report.txt"; // куда сохраняется финальный текстовый отчёт (3 колонки)
    std::string output_json_path;    // если не пусто — дополнительно сохранить агрегированный JSON
    std::string output_html_path;    // если не пусто — дополнительно сохранить HTML-версию отчёта (v1.1.0)

    // ---- batch-режим (v1.1.0): список целей из файла вместо одной позиционной цели ----
    std::string targets_file;        // если не пусто — цели читаются построчно отсюда
    int parallel_targets = 1;        // сколько целей сканировать одновременно (--parallel)

    // ---- resume для batch-режима (v1.2.0) ----
    // Каждая batch-цель, для которой run_target() завершился (успешно или с ошибкой —
    // ошибка тоже осмысленный результат, отчёт с NOTES уже записан), помечается
    // "готово" в state-файле. --resume пропускает уже помеченные цели при перезапуске
    // после Ctrl+C/краша, вместо того чтобы сканировать всё заново с нуля.
    bool resume = false;             // пропускать цели, уже отмеченные в state-файле
    std::string state_file;          // "" = дефолт: "<targets-file>.state"

    // ---- throttle-профиль (v1.2.0): единая ручка на агрессивность всех трёх стадий ----
    // "" / "normal" — ничего не меняет (пресет уровня остаётся как есть).
    // "stealth"     — ниже timing/threads/rate-limit на всех стадиях сразу.
    // "aggressive"  — выше threads/rate-limit, максимальный timing nmap.
    // Применяется ПОСЛЕ пресета уровня, но ДО явных точечных флагов
    // (--paths-threads и т.п. всегда перекрывают профиль, как и пресет уровня).
    std::string profile;
    int vuln_rate_limit = 0;         // nuclei -rate-limit; 0 = не передавать (дефолт nuclei)
    int vuln_concurrency = 0;        // nuclei -c; 0 = не передавать (дефолт nuclei)
    int paths_rate_limit = 0;        // feroxbuster --rate-limit; 0 = не передавать (без лимита)
};

// Применяет пресет параметров для opts.level (1..5).
// Вызывается ДО разбора остальных CLI-флагов, так что явно переданные флаги
// (--ports, --tags, --wordlist и т.п.) всегда перекрывают пресет уровня.
void apply_level_preset(ScanOptions& opts);

// Применяет throttle-профиль (stealth/normal/aggressive) к opts.
// Вызывается ПОСЛЕ apply_level_preset(), но ДО разбора точечных флагов
// (--paths-threads и т.п.), чтобы явные флаги всегда были последним словом.
// Бросает std::invalid_argument на неизвестное имя профиля.
void apply_throttle_profile(ScanOptions& opts, const std::string& profile);

// Короткое человекочитаемое описание уровня, используется в --help и в отчёте.
std::string level_description(int level);

} // namespace scanner

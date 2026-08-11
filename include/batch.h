#pragma once
#include <string>
#include <vector>
#include <set>
#include <mutex>
#include <fstream>
#include <cstdio>

namespace scanner {

// Читает список целей из файла: одна цель на строку, пустые строки и строки,
// начинающиеся с '#', игнорируются. Пробелы по краям обрезаются.
// Бросает std::runtime_error, если файл не удалось открыть.
std::vector<std::string> load_targets_file(const std::string& path);

// Превращает произвольную цель (IP/домен) в безопасный фрагмент имени файла:
// всё, что не [A-Za-z0-9._-], заменяется на '_'.
std::string sanitize_for_filename(const std::string& target);

// Вставляет "_<target>" перед расширением пути (или в конец, если расширения нет).
// Используется в batch-режиме, чтобы каждая цель писала отчёт в свой файл, а не
// перезаписывала report.txt соседней цели.
//   derive_batch_path("report.txt", "10.0.0.5")   -> "report_10.0.0.5.txt"
//   derive_batch_path("out/scan.json", "a.b.com")  -> "out/scan_a.b.com.json"
std::string derive_batch_path(const std::string& base_path, const std::string& target);

// Простой потокобезопасный счётчик прогресса для консольного вывода в batch-режиме
// (несколько целей сканируются параллельно, поэтому обычная перезаписывающаяся
// строка таймера, как в одиночном режиме, не подходит — вместо неё построчный лог
// "начал/закончил" с мьютексом, чтобы строки разных потоков не перемешивались).
class BatchProgress {
public:
    BatchProgress(size_t total) : total_(total) {}

    void report_started(const std::string& target) {
        std::lock_guard<std::mutex> lock(mtx_);
        size_t n = ++started_;
        std::fprintf(stderr, "[batch] (%zu/%zu) старт: %s\n", n, total_, target.c_str());
    }

    // duration_s / findings / ports / paths — краткая сводка по завершившейся цели
    void report_finished(const std::string& target, bool ok, long long duration_s,
                          size_t ports, size_t findings, size_t paths) {
        std::lock_guard<std::mutex> lock(mtx_);
        size_t n = ++finished_;
        std::fprintf(stderr, "[batch] (%zu/%zu) %s: %s | %02lld:%02lld:%02lld | портов=%zu находок=%zu страниц=%zu\n",
                     n, total_, ok ? "готово" : "ошибка", target.c_str(),
                     duration_s / 3600, (duration_s % 3600) / 60, duration_s % 60,
                     ports, findings, paths);
    }

private:
    size_t total_;
    size_t started_ = 0;
    size_t finished_ = 0;
    std::mutex mtx_;
};

// ---------------------------------------------------------------------------
// Resume для batch-режима (v1.2.0). Дефолтный путь к state-файлу —
// "<targets-file>.state". Формат — простой текстовый список целей, по одной
// на строку, дописывается по одной строке сразу после того, как run_target()
// завершается для этой цели (успешно или с ошибкой — неважно, отчёт с NOTES
// уже сохранён, повторная попытка без вмешательства человека даст тот же
// результат). Именно поэтому запись идёт построчно с немедленным flush —
// при Ctrl+C/креше теряется максимум текущая недописанная цель, а не весь
// прогресс с начала батча.
// ---------------------------------------------------------------------------

// "<targets-file>.state" — путь по умолчанию, если --state-file не задан явно.
std::string default_state_path(const std::string& targets_file);

// Загружает список уже обработанных целей из state-файла.
// Если файла нет — просто возвращает пустой набор (это НЕ ошибка: это первый запуск).
std::set<std::string> load_completed_targets(const std::string& state_path);

// Потокобезопасная запись в state-файл: несколько целей в batch-режиме
// сканируются параллельно и финишируют в произвольном порядке из разных потоков.
class ResumeState {
public:
    explicit ResumeState(const std::string& state_path)
        : out_(state_path, std::ios::app) {}

    bool ok() const { return static_cast<bool>(out_); }

    void mark_done(const std::string& target) {
        std::lock_guard<std::mutex> lock(mtx_);
        out_ << target << "\n";
        out_.flush();
    }

private:
    std::ofstream out_;
    std::mutex mtx_;
};

} // namespace scanner

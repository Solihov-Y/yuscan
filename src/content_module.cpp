#include "content_module.h"
#include "process_runner.h"

#include <nlohmann/json.hpp>
#include <iostream>
#include <sstream>
#include <mutex>
#include <fstream>

namespace scanner {

using json = nlohmann::json;

namespace {
// Реальный бинарь этой стадии — внешняя, отдельно устанавливаемая зависимость
// (см. системные требования в README). Название нарочно не всплывает нигде,
// кроме этой одной строки.
constexpr const char* kContentScanBin = "feroxbuster";
} // namespace

bool run_content_scan(const std::string& base_url, ScanResult& result, const ScanOptions& opts) {
    std::ifstream wl_check(opts.wordlist);
    if (!wl_check.good()) {
        std::string msg = "[content] вордлист не найден: " + opts.wordlist
                         + " — пропускаю перебор путей для " + base_url;
        result.add_note(msg);
        if (opts.verbose) std::cerr << msg << "\n";
        return true; // не фатально для всего скана
    }

    std::vector<std::string> argv = {
        kContentScanBin, "-u", base_url, "-w", opts.wordlist,
        "--json", "--silent",
        "-t", std::to_string(opts.paths_threads),
        "-d", std::to_string(opts.paths_depth),
        "-k" // не валидировать TLS-сертификат (self-signed на внутренних хостах — частый случай)
    };
    if (!opts.paths_extensions.empty()) {
        argv.push_back("-x");
        argv.push_back(opts.paths_extensions);
    }
    if (opts.paths_rate_limit > 0) {
        argv.push_back("--rate-limit");
        argv.push_back(std::to_string(opts.paths_rate_limit));
    }

    if (opts.verbose) {
        std::cerr << "[content] запускаю перебор путей по " << base_url << " ...\n";
    }

    ProcResult pr = run_process(argv, opts.paths_timeout_sec);
    if (pr.exit_code == 127) {
        result.add_note("[content] ошибка: инструмент перебора путей не найден в PATH");
        if (opts.verbose) std::cerr << "[content] ошибка: инструмент перебора путей не найден в PATH\n";
        return false;
    }
    if (pr.timed_out) {
        std::string msg = "[content] предупреждение: превышен таймаут (" + std::to_string(opts.paths_timeout_sec)
                         + "s) для " + base_url + ", результат может быть неполным";
        result.add_note(msg);
        if (opts.verbose) std::cerr << msg << "\n";
    }

    std::vector<WebPath> found;
    std::istringstream stream(pr.output);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.empty() || line[0] != '{') continue;
        try {
            json j = json::parse(line);
            if (j.value("type", "") != "response") continue; // фильтруем служебные записи (stats и т.п.)

            int status = j.value("status", 0);
            if (status == 404 || status == 0) continue;

            WebPath wp;
            wp.url = j.value("url", "");
            wp.status_code = status;
            wp.content_length = j.value("content_length", -1LL);
            found.push_back(std::move(wp));
        } catch (const std::exception& e) {
            if (opts.verbose) {
                std::cerr << "[content] не удалось распарсить строку JSON: " << e.what() << "\n";
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(result.mtx);
        for (auto& p : found) result.paths.push_back(std::move(p));
    }

    if (opts.verbose) {
        std::cerr << "[content] готово: найдено " << found.size() << " путей на " << base_url << "\n";
    }
    return true;
}

} // namespace scanner

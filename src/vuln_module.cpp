#include "vuln_module.h"
#include "process_runner.h"

#include <nlohmann/json.hpp>
#include <iostream>
#include <sstream>
#include <mutex>
#include <cctype>

namespace scanner {

using json = nlohmann::json;

namespace {
// Реальный бинарь этой стадии — внешняя, отдельно устанавливаемая зависимость
// (см. системные требования в README). Название нарочно не всплывает нигде,
// кроме этой одной строки.
constexpr const char* kVulnScanBin = "nuclei";
} // namespace

bool run_vuln_scan(const std::vector<std::string>& http_urls, ScanResult& result, const ScanOptions& opts) {
    if (http_urls.empty()) {
        result.add_note("[vuln] нет HTTP(S)-целей — пропускаю");
        if (opts.verbose) std::cerr << "[vuln] нет HTTP(S)-целей — пропускаю\n";
        return true;
    }

    std::vector<std::string> argv = {kVulnScanBin, "-jsonl", "-silent", "-duc", "-omit-raw", "-timeout", "10"};
    for (const auto& u : http_urls) {
        argv.push_back("-u");
        argv.push_back(u);
    }
    if (!opts.vuln_severity.empty()) {
        argv.push_back("-severity");
        argv.push_back(opts.vuln_severity);
    }
    if (!opts.vuln_tags.empty()) {
        argv.push_back("-tags");
        argv.push_back(opts.vuln_tags);
    }
    if (opts.vuln_rate_limit > 0) {
        argv.push_back("-rate-limit");
        argv.push_back(std::to_string(opts.vuln_rate_limit));
    }
    if (opts.vuln_concurrency > 0) {
        argv.push_back("-c");
        argv.push_back(std::to_string(opts.vuln_concurrency));
    }

    if (opts.verbose) {
        std::cerr << "[vuln] запускаю детект уязвимостей по " << http_urls.size() << " URL(ам)...\n";
    }

    ProcResult pr = run_process(argv, opts.vuln_timeout_sec);
    if (pr.exit_code == 127) {
        result.add_note("[vuln] ошибка: инструмент детекта уязвимостей не найден в PATH");
        if (opts.verbose) std::cerr << "[vuln] ошибка: инструмент детекта уязвимостей не найден в PATH\n";
        return false;
    }
    if (pr.timed_out) {
        std::string msg = "[vuln] предупреждение: превышен таймаут (" + std::to_string(opts.vuln_timeout_sec)
                         + "s), результат может быть неполным";
        result.add_note(msg);
        if (opts.verbose) std::cerr << msg << "\n";
    }

    std::vector<Finding> found;
    std::istringstream stream(pr.output);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.empty() || line[0] != '{') continue; // пропускаем баннеры/пустые строки
        try {
            json j = json::parse(line);
            Finding f;
            f.template_id = j.value("template-id", "");
            f.matched_at = j.value("matched-at", j.value("host", ""));

            if (j.contains("info") && j["info"].is_object()) {
                const auto& info = j["info"];
                f.name = info.value("name", f.template_id);
                f.severity = info.value("severity", "unknown");

                if (info.contains("classification") && info["classification"].is_object()) {
                    const auto& cls = info["classification"];
                    if (cls.contains("cve-id") && cls["cve-id"].is_array() && !cls["cve-id"].empty()) {
                        f.cve_id = cls["cve-id"][0].get<std::string>();
                        // формат cve-id отдаётся в нижнем регистре — приводим к стандартному виду
                        for (auto& c : f.cve_id) c = std::toupper(static_cast<unsigned char>(c));
                    }
                }
            }
            if (f.cve_id.empty() && f.template_id.rfind("CVE-", 0) == 0) {
                f.cve_id = f.template_id;
            }
            found.push_back(std::move(f));
        } catch (const std::exception& e) {
            if (opts.verbose) {
                std::cerr << "[vuln] не удалось распарсить строку JSON: " << e.what() << "\n";
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(result.mtx);
        for (auto& f : found) result.findings.push_back(std::move(f));
    }

    if (opts.verbose) {
        std::cerr << "[vuln] готово: найдено " << found.size() << " срабатываний\n";
    }
    return true;
}

} // namespace scanner

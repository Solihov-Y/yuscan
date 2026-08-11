#include "target.h"
#include "options.h"
#include "ports_module.h"
#include "vuln_module.h"
#include "content_module.h"
#include "aggregator.h"
#include "scan_timer.h"
#include "batch.h"

#include <iostream>
#include <fstream>
#include <thread>
#include <vector>
#include <string>
#include <atomic>
#include <mutex>
#include <algorithm>
#include <set>
#include <arpa/inet.h>

using namespace scanner;

namespace {

void print_usage(const char* argv0) {
    std::cout <<
        "yuscan — сканер портов, уязвимостей и страниц сайта\n\n"
        "Использование: " << argv0 << " <target> [опции]\n"
        "           или: " << argv0 << " --targets-file <path> [опции]\n\n"
        "  target                    IP или домен, например 127.0.0.1 или example.com\n\n"
        "Опции:\n"
        "  --level <1-5>             глубина скана (по умолч. 3):\n"
        "                               1 " << level_description(1) << "\n"
        "                               2 " << level_description(2) << "\n"
        "                               3 " << level_description(3) << "\n"
        "                               4 " << level_description(4) << "\n"
        "                               5 " << level_description(5) << "\n"
        "  --output <path>           куда сохранить текстовый отчёт (по умолч. report.txt)\n"
        "  --json <path>             дополнительно сохранить агрегированный отчёт в JSON\n"
        "  --html <path>             дополнительно сохранить отчёт в HTML (v1.1.0)\n"
        "  --verbose                 печатать диагностику стадий в stderr во время скана\n"
        "                             (по умолчанию во время скана виден только таймер)\n\n"
        "Batch-режим (v1.1.0) — несколько целей за один запуск:\n"
        "  --targets-file <path>     список целей, по одной на строку (# — комментарий)\n"
        "                             заменяет позиционный <target>\n"
        "  --parallel <n>             сколько целей сканировать одновременно (по умолч. 1)\n"
        "                             --output/--json/--html в этом режиме используются как\n"
        "                             шаблон: report.txt -> report_<target>.txt для каждой цели\n"
        "  --resume                   пропускать цели, уже отмеченные готовыми в state-файле\n"
        "                             (по умолчанию \"<targets-file>.state\", копится всегда,\n"
        "                             используется на пропуск только с этим флагом)\n"
        "  --state-file <path>        свой путь к state-файлу вместо дефолтного\n\n"
        "Throttle-профиль (v1.2.0) — единая ручка на агрессивность всех трёх стадий сразу,\n"
        "перекрывает timing/threads/rate-limit из пресета уровня (но не сам набор проверок):\n"
        "  --profile <stealth|normal|aggressive>   по умолч. normal (= как задал --level)\n\n"
        "Точечные переопределения пресета уровня (перекрывают --level):\n"
        "  --ports <spec>            список/диапазон портов, напр. 1-65535\n"
        "  --wordlist <path>         вордлист для перебора путей\n"
        "  --paths-threads <n>       потоки при переборе путей\n"
        "  --paths-depth <n>         глубина рекурсии при переборе путей\n"
        "  --severity <list>         фильтр severity для детекта уязвимостей, напр. high,critical\n"
        "  --tags <list>             фильтр тегов для детекта уязвимостей (\"\" = все проверки)\n"
        "  --no-content               отключить перебор путей/страниц\n"
        "  --no-vuln                  отключить детект уязвимостей\n"
        "  --ip-only                  проверять HTTP(S) только по IP, без исходного хостнейма\n"
        "  --ports-timeout <sec>      таймаут стадии разведки портов\n"
        "  --vuln-timeout <sec>       таймаут стадии детекта уязвимостей\n"
        "  --paths-timeout <sec>      таймаут перебора путей на один адрес\n"
        "  -h, --help                показать эту справку\n\n"
        "Во время одиночного скана на экране виден только счётчик времени. В batch-режиме\n"
        "вместо него — построчный лог старта/финиша по каждой цели (в stderr).\n";
}

bool is_ip_literal(const std::string& s) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, s.c_str(), &a4) == 1 || inet_pton(AF_INET6, s.c_str(), &a6) == 1;
}

// Строит список HTTP(S)-URL для проверки: по каждому открытому web-порту —
// адрес по разрешённому IP, и (если target — хостнейм, а не голый IP) ещё и
// адрес по исходному хостнейму. Это важно для virtual-hosting/WAF/CDN: запрос
// "в лоб" по IP нередко попадает в другой vhost/дефолтную страницу, чем то,
// что реально отдаётся по имени сайта.
std::vector<std::string> build_http_urls(const std::string& target, const ScanResult& result,
                                          const ScanOptions& opts) {
    std::vector<std::string> hosts;
    std::string ip = result.resolved_ip.empty() ? target : result.resolved_ip;
    hosts.push_back(ip);

    if (opts.check_hostname_and_ip && !is_ip_literal(target) && target != ip) {
        hosts.push_back(target);
    }

    std::vector<std::string> urls;
    for (const auto& p : result.ports) {
        if (!p.is_http) continue;
        for (const auto& h : hosts) {
            urls.push_back(p.scheme + "://" + h + ":" + std::to_string(p.number));
        }
    }
    return urls;
}

struct TargetOutcome {
    bool ports_ok = false;
    long long duration_s = 0;
    size_t ports = 0, findings = 0, paths = 0;
};

// Выполняет полный пайплайн (порты -> уязвимости + пути) для одной цели и
// пишет её report.txt/(json)/(html). show_live_timer управляет тем, рисуется
// ли перезаписывающаяся строка таймера (только в одиночном режиме — в batch
// несколько целей одновременно рисовали бы поверх друг друга).
TargetOutcome run_target(const std::string& target, const ScanOptions& opts,
                          const std::string& report_path, const std::string& json_path,
                          const std::string& html_path, bool show_live_timer) {
    ScanResult result;
    result.target_input = target;
    result.resolved_ip = target;

    ScanMeta meta;
    meta.level = opts.level;
    meta.level_desc = level_description(opts.level);
    meta.started_at = std::chrono::system_clock::now();

    ScanTimer timer(target, opts.level, /*live_display=*/show_live_timer && !opts.verbose);
    timer.start();

    bool ports_ok = run_port_scan(target, result, opts);

    if (ports_ok) {
        std::vector<std::string> http_urls = build_http_urls(target, result, opts);

        std::vector<std::thread> workers;
        if (!opts.skip_vuln_scan) {
            workers.emplace_back([&]() { run_vuln_scan(http_urls, result, opts); });
        }
        if (!opts.skip_content_discovery) {
            for (const auto& url : http_urls) {
                workers.emplace_back([&, url]() { run_content_scan(url, result, opts); });
            }
        }
        for (auto& t : workers) t.join();
    } else {
        result.add_note("[yuscan] критическая ошибка на стадии разведки портов — остальные стадии пропущены");
    }

    meta.finished_at = std::chrono::system_clock::now();
    meta.duration = timer.stop();

    std::ofstream report_out(report_path);
    if (report_out) {
        write_report(result, meta, report_out);
    } else {
        std::cerr << "[!] Не удалось записать отчёт в " << report_path << "\n";
    }

    if (!json_path.empty()) {
        std::ofstream json_out(json_path);
        if (json_out) json_out << to_json(result, meta);
        else std::cerr << "[!] Не удалось записать JSON в " << json_path << "\n";
    }

    if (!html_path.empty()) {
        std::ofstream html_out(html_path);
        if (html_out) write_html_report(result, meta, html_out);
        else std::cerr << "[!] Не удалось записать HTML в " << html_path << "\n";
    }

    TargetOutcome out;
    out.ports_ok = ports_ok;
    out.duration_s = meta.duration.count();
    out.ports = result.ports.size();
    out.findings = result.findings.size();
    out.paths = result.paths.size();
    return out;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string target;
    ScanOptions opts;

    // ---- Первый проход: только --level и --profile, чтобы применить пресет+профиль
    //      ДО остальных флагов (явные флаги, разобранные ниже, всегда перекрывают их) ----
    std::string profile_arg;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--level" && i + 1 < argc) {
            opts.level = std::stoi(argv[i + 1]);
        } else if (a == "--profile" && i + 1 < argc) {
            profile_arg = argv[i + 1];
        }
    }
    if (opts.level < 1 || opts.level > 5) {
        std::cerr << "Ошибка: --level должен быть в диапазоне 1-5 (получено " << opts.level << ")\n";
        return 2;
    }
    apply_level_preset(opts);
    try {
        apply_throttle_profile(opts, profile_arg);
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << "\n";
        return 2;
    }

    // ---- Второй проход: остальные флаги, каждый явно перекрывает пресет уровня ----
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Ошибка: флагу " << flag << " требуется значение\n";
                std::exit(2);
            }
            return argv[++i];
        };

        if (a == "-h" || a == "--help") { print_usage(argv[0]); return 0; }
        else if (a == "--level") { next("--level"); /* уже обработан выше */ }
        else if (a == "--ports") opts.ports = next("--ports");
        else if (a == "--wordlist") opts.wordlist = next("--wordlist");
        else if (a == "--paths-threads") opts.paths_threads = std::stoi(next("--paths-threads"));
        else if (a == "--paths-depth") opts.paths_depth = std::stoi(next("--paths-depth"));
        else if (a == "--severity") opts.vuln_severity = next("--severity");
        else if (a == "--tags") opts.vuln_tags = next("--tags");
        else if (a == "--no-content") opts.skip_content_discovery = true;
        else if (a == "--no-vuln") opts.skip_vuln_scan = true;
        else if (a == "--ip-only") opts.check_hostname_and_ip = false;
        else if (a == "--json") opts.output_json_path = next("--json");
        else if (a == "--html") opts.output_html_path = next("--html");
        else if (a == "--output") opts.report_path = next("--output");
        else if (a == "--verbose") opts.verbose = true;
        else if (a == "--targets-file") opts.targets_file = next("--targets-file");
        else if (a == "--parallel") opts.parallel_targets = std::stoi(next("--parallel"));
        else if (a == "--resume") opts.resume = true;
        else if (a == "--state-file") opts.state_file = next("--state-file");
        else if (a == "--profile") { next("--profile"); /* уже обработан в первом проходе */ }
        else if (a == "--ports-timeout") opts.ports_timeout_sec = std::stoi(next("--ports-timeout"));
        else if (a == "--vuln-timeout") opts.vuln_timeout_sec = std::stoi(next("--vuln-timeout"));
        else if (a == "--paths-timeout") opts.paths_timeout_sec = std::stoi(next("--paths-timeout"));
        else if (a.rfind("--", 0) == 0) {
            std::cerr << "Неизвестный флаг: " << a << "\n";
            return 2;
        } else if (target.empty()) {
            target = a;
        } else {
            std::cerr << "Лишний позиционный аргумент: " << a << "\n";
            return 2;
        }
    }

    if (opts.parallel_targets < 1) {
        std::cerr << "Ошибка: --parallel должен быть >= 1 (получено " << opts.parallel_targets << ")\n";
        return 2;
    }
    if (opts.targets_file.empty() && (opts.resume || !opts.state_file.empty())) {
        std::cerr << "Ошибка: --resume/--state-file имеют смысл только вместе с --targets-file\n";
        return 2;
    }

    // ---- Одиночный режим (как раньше): один позиционный target, без изменений в поведении ----
    if (opts.targets_file.empty()) {
        if (target.empty()) {
            std::cerr << "Ошибка: не указан target (или используйте --targets-file)\n";
            print_usage(argv[0]);
            return 1;
        }
        TargetOutcome r = run_target(target, opts, opts.report_path, opts.output_json_path,
                                      opts.output_html_path, /*show_live_timer=*/true);

        std::cout << "[yuscan] готово за " << format_duration(std::chrono::seconds(r.duration_s))
                   << " | портов: " << r.ports << " | находок: " << r.findings << " | страниц: " << r.paths
                   << "\n[yuscan] отчёт сохранён -> " << opts.report_path;
        if (!opts.output_json_path.empty()) std::cout << "  |  JSON -> " << opts.output_json_path;
        if (!opts.output_html_path.empty()) std::cout << "  |  HTML -> " << opts.output_html_path;
        std::cout << "\n";
        return r.ports_ok ? 0 : 3;
    }

    // ---- Batch-режим: список целей из файла ----
    if (!target.empty()) {
        std::cerr << "Ошибка: нельзя одновременно указать позиционный target и --targets-file\n";
        return 2;
    }

    std::vector<std::string> targets;
    try {
        targets = load_targets_file(opts.targets_file);
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << "\n";
        return 2;
    }
    if (targets.empty()) {
        std::cerr << "Ошибка: файл целей пуст (" << opts.targets_file << ")\n";
        return 2;
    }

    std::string state_path = opts.state_file.empty() ? default_state_path(opts.targets_file) : opts.state_file;

    if (opts.resume) {
        std::set<std::string> done = load_completed_targets(state_path);
        if (!done.empty()) {
            size_t before = targets.size();
            std::vector<std::string> remaining;
            remaining.reserve(targets.size());
            for (auto& t : targets) {
                if (!done.count(t)) remaining.push_back(t);
            }
            targets = std::move(remaining);
            std::cerr << "[batch] --resume: пропускаю " << (before - targets.size())
                       << " уже готовых целей из " << state_path << "\n";
        }
        if (targets.empty()) {
            std::cout << "[batch] все цели уже отмечены готовыми в " << state_path
                       << " — сканировать нечего (удали state-файл для полного перезапуска)\n";
            return 0;
        }
    }

    ResumeState resume_state(state_path);
    if (!resume_state.ok()) {
        std::cerr << "[!] Не удалось открыть state-файл на запись: " << state_path
                   << " (--resume в следующий раз не сработает, но сам скан продолжится)\n";
    }

    std::cerr << "[batch] целей: " << targets.size() << " | параллельно: " << opts.parallel_targets << "\n";

    BatchProgress progress(targets.size());
    std::atomic<size_t> next_idx{0};
    std::atomic<int> failures{0};
    std::mutex summary_mtx;
    std::vector<std::pair<std::string, TargetOutcome>> summaries;

    auto worker = [&]() {
        for (;;) {
            size_t idx = next_idx.fetch_add(1);
            if (idx >= targets.size()) break;
            const std::string& t = targets[idx];

            progress.report_started(t);
            std::string rpath = derive_batch_path(opts.report_path, t);
            std::string jpath = opts.output_json_path.empty() ? "" : derive_batch_path(opts.output_json_path, t);
            std::string hpath = opts.output_html_path.empty() ? "" : derive_batch_path(opts.output_html_path, t);

            TargetOutcome r = run_target(t, opts, rpath, jpath, hpath, /*show_live_timer=*/false);
            resume_state.mark_done(t);
            if (!r.ports_ok) failures.fetch_add(1);
            progress.report_finished(t, r.ports_ok, r.duration_s, r.ports, r.findings, r.paths);

            std::lock_guard<std::mutex> lock(summary_mtx);
            summaries.emplace_back(t, r);
        }
    };

    size_t pool_size = std::min<size_t>(static_cast<size_t>(opts.parallel_targets), targets.size());
    std::vector<std::thread> pool;
    for (size_t i = 0; i < pool_size; ++i) pool.emplace_back(worker);
    for (auto& t : pool) t.join();

    size_t total_ports = 0, total_findings = 0, total_paths = 0;
    for (const auto& kv : summaries) {
        total_ports += kv.second.ports; total_findings += kv.second.findings; total_paths += kv.second.paths;
    }

    std::cout << "[batch] завершено: " << targets.size() << " целей, ошибок: " << failures.load()
               << " | портов всего: " << total_ports << " | находок всего: " << total_findings
               << " | страниц всего: " << total_paths
               << "\n[batch] отчёты по каждой цели: " << derive_batch_path(opts.report_path, "TARGET")
               << "\n[batch] state (для --resume): " << state_path << "\n";

    return failures.load() == 0 ? 0 : 3;
}

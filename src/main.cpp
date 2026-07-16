#include "target.h"
#include "options.h"
#include "ports_module.h"
#include "vuln_module.h"
#include "content_module.h"
#include "aggregator.h"
#include "scan_timer.h"

#include <iostream>
#include <fstream>
#include <thread>
#include <vector>
#include <string>
#include <arpa/inet.h>

using namespace scanner;

namespace {

void print_usage(const char* argv0) {
    std::cout <<
        "yuscan — сканер портов, уязвимостей и страниц сайта\n\n"
        "Использование: " << argv0 << " <target> [опции]\n\n"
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
        "  --verbose                 печатать диагностику стадий в stderr во время скана\n"
        "                             (по умолчанию во время скана виден только таймер)\n\n"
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
        "Во время скана на экране виден только счётчик времени. Полный отчёт (в трёх\n"
        "колонках: порты | CVE/инъекции | страницы+коды ответа) пишется в report.txt\n"
        "только после того, как скан полностью завершится.\n";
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

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string target;
    ScanOptions opts;

    // ---- Первый проход: только --level, чтобы применить пресет ДО остальных флагов
    //      (явные флаги, разобранные ниже, всегда перекрывают пресет уровня) ----
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--level" && i + 1 < argc) {
            opts.level = std::stoi(argv[i + 1]);
        }
    }
    if (opts.level < 1 || opts.level > 5) {
        std::cerr << "Ошибка: --level должен быть в диапазоне 1-5 (получено " << opts.level << ")\n";
        return 2;
    }
    apply_level_preset(opts);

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
        else if (a == "--output") opts.report_path = next("--output");
        else if (a == "--verbose") opts.verbose = true;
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

    if (target.empty()) {
        std::cerr << "Ошибка: не указан target\n";
        print_usage(argv[0]);
        return 1;
    }

    ScanResult result;
    result.target_input = target;
    result.resolved_ip = target;

    ScanMeta meta;
    meta.level = opts.level;
    meta.level_desc = level_description(opts.level);
    meta.started_at = std::chrono::system_clock::now();

    // ---- Живой таймер: пока идёт скан, на экране видно только счётчик времени.
    //      В --verbose таймер не рисует перезаписывающуюся строку (чтобы не
    //      наезжать на диагностику стадий), но длительность всё равно считает. ----
    ScanTimer timer(target, opts.level, /*live_display=*/!opts.verbose);
    timer.start();

    // ---- Стадия 1: разведка портов (нужна до всего остального — только она
    //      знает, какие порты HTTP, и резолвит IP цели) ----
    bool ports_ok = run_port_scan(target, result, opts);

    if (ports_ok) {
        std::vector<std::string> http_urls = build_http_urls(target, result, opts);

        // ---- Стадия 2: детект уязвимостей и перебор путей — параллельно друг с другом ----
        std::vector<std::thread> workers;

        if (!opts.skip_vuln_scan) {
            workers.emplace_back([&]() {
                run_vuln_scan(http_urls, result, opts);
            });
        }

        if (!opts.skip_content_discovery) {
            for (const auto& url : http_urls) {
                workers.emplace_back([&, url]() {
                    run_content_scan(url, result, opts);
                });
            }
        }

        for (auto& t : workers) t.join();
    } else {
        result.add_note("[yuscan] критическая ошибка на стадии разведки портов — остальные стадии пропущены");
    }

    meta.finished_at = std::chrono::system_clock::now();
    meta.duration = timer.stop(); // останавливает и (если был живой таймер) стирает строку

    // ---- Отчёт: пишется ЦЕЛИКОМ только после завершения всего скана ----
    std::ofstream report_out(opts.report_path);
    if (report_out) {
        write_report(result, meta, report_out);
    } else {
        std::cerr << "[!] Не удалось записать отчёт в " << opts.report_path << "\n";
    }

    if (!opts.output_json_path.empty()) {
        std::ofstream json_out(opts.output_json_path);
        if (json_out) {
            json_out << to_json(result, meta);
        } else {
            std::cerr << "[!] Не удалось записать JSON в " << opts.output_json_path << "\n";
        }
    }

    // ---- Единственное, что печатается после завершения — короткая финальная строка ----
    std::cout << "[yuscan] готово за " << format_duration(meta.duration)
               << " | портов: " << result.ports.size()
               << " | находок: " << result.findings.size()
               << " | страниц: " << result.paths.size()
               << "\n[yuscan] отчёт сохранён -> " << opts.report_path;
    if (!opts.output_json_path.empty()) {
        std::cout << "  |  JSON -> " << opts.output_json_path;
    }
    std::cout << "\n";

    return ports_ok ? 0 : 3;
}

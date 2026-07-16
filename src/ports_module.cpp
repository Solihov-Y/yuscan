#include "ports_module.h"
#include "process_runner.h"

#include <pugixml.hpp>
#include <iostream>
#include <mutex>
#include <set>

namespace scanner {

namespace {

// Реальный бинарь этой стадии — внешняя, отдельно устанавливаемая зависимость
// (см. системные требования в README). Название нарочно не всплывает нигде,
// кроме этой одной строки: весь остальной код и весь вывод оперируют только
// понятием "разведка портов".
constexpr const char* kPortScanBin = "nmap";

// Порты, которые почти всегда HTTP(S), даже если стадия не подписала сервис явно
bool looks_like_http_port(int port) {
    static const std::set<int> known = {
        80, 443, 8080, 8443, 8000, 8008, 8888, 8081, 9000, 9090, 3000, 5000, 5601
    };
    return known.count(port) > 0;
}

bool looks_like_tls_port(int port) {
    static const std::set<int> known = {443, 8443, 9443};
    return known.count(port) > 0;
}

} // namespace

bool run_port_scan(const std::string& target, ScanResult& result, const ScanOptions& opts) {
    std::vector<std::string> argv = {kPortScanBin, "-sV", "-Pn", opts.ports_timing, "--open"};
    if (opts.ports_script_scan) {
        argv.push_back("-sC");
    }
    if (opts.ports_version_intensity >= 0) {
        argv.push_back("--version-intensity");
        argv.push_back(std::to_string(opts.ports_version_intensity));
    }
    if (!opts.ports.empty()) {
        argv.push_back("-p");
        argv.push_back(opts.ports);
    } else if (!opts.top_ports.empty()) {
        argv.push_back("--top-ports");
        argv.push_back(opts.top_ports);
    }
    argv.push_back("-oX");
    argv.push_back("-");
    argv.push_back(target);

    if (opts.verbose) {
        std::cerr << "[ports] запускаю разведку портов на " << target << " ...\n";
    }

    ProcResult pr = run_process(argv, opts.ports_timeout_sec);
    if (pr.exit_code == 127) {
        result.add_note("[ports] ошибка: инструмент разведки портов не найден в PATH");
        if (opts.verbose) std::cerr << "[ports] ошибка: инструмент разведки портов не найден в PATH\n";
        return false;
    }
    if (pr.timed_out) {
        std::string msg = "[ports] предупреждение: превышен таймаут (" + std::to_string(opts.ports_timeout_sec)
                         + "s), результат может быть неполным";
        result.add_note(msg);
        if (opts.verbose) std::cerr << msg << "\n";
    }

    pugi::xml_document doc;
    pugi::xml_parse_result parse_res = doc.load_string(pr.output.c_str());
    if (!parse_res) {
        std::string msg = std::string("[ports] не удалось распарсить вывод разведки портов: ") + parse_res.description();
        result.add_note(msg);
        if (opts.verbose) std::cerr << msg << "\n";
        return true; // не фатально — просто нет портов
    }

    auto nmaprun = doc.child("nmaprun");
    auto host = nmaprun.child("host");
    if (!host) {
        result.add_note("[ports] хост не ответил / недоступен");
        if (opts.verbose) std::cerr << "[ports] хост не ответил / недоступен\n";
        return true;
    }

    std::string resolved_ip;
    for (auto addr : host.children("address")) {
        std::string addrtype = addr.attribute("addrtype").as_string();
        if (addrtype == "ipv4" || addrtype == "ipv6") {
            resolved_ip = addr.attribute("addr").as_string();
            break;
        }
    }

    std::vector<Port> found_ports;
    auto ports_node = host.child("ports");
    for (auto port_node : ports_node.children("port")) {
        Port p;
        p.number = port_node.attribute("portid").as_int();
        p.protocol = port_node.attribute("protocol").as_string();

        auto state = port_node.child("state");
        p.state = state.attribute("state").as_string();
        if (p.state != "open") continue; // --open уже фильтрует, но перестрахуемся

        auto service = port_node.child("service");
        if (service) {
            p.service = service.attribute("name").as_string();
            p.product = service.attribute("product").as_string();
            p.version = service.attribute("version").as_string();

            auto cpe_node = service.child("cpe");
            if (cpe_node) p.cpe = cpe_node.child_value();

            std::string tunnel = service.attribute("tunnel").as_string();
            if (p.service.find("http") != std::string::npos || tunnel == "ssl") {
                p.is_http = true;
                p.scheme = (tunnel == "ssl" || p.service.find("https") != std::string::npos || p.service.find("ssl") != std::string::npos)
                           ? "https" : "http";
            }
        }
        if (!p.is_http && looks_like_http_port(p.number)) {
            p.is_http = true;
            p.scheme = looks_like_tls_port(p.number) ? "https" : "http";
        }
        if (p.is_http && p.scheme.empty()) {
            p.scheme = looks_like_tls_port(p.number) ? "https" : "http";
        }

        found_ports.push_back(std::move(p));
    }

    {
        std::lock_guard<std::mutex> lock(result.mtx);
        if (!resolved_ip.empty()) result.resolved_ip = resolved_ip;
        for (auto& p : found_ports) result.ports.push_back(std::move(p));
    }

    if (opts.verbose) {
        std::cerr << "[ports] готово: найдено " << found_ports.size() << " открытых портов\n";
    }
    return true;
}

} // namespace scanner

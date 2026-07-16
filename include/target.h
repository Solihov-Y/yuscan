#pragma once
#include <string>
#include <vector>
#include <mutex>

namespace scanner {

// Один открытый порт + определённый на нём сервис
struct Port {
    int number = 0;
    std::string protocol;   // tcp / udp
    std::string state;      // open / filtered
    std::string service;    // http, ssh, mysql...
    std::string product;    // nginx, OpenSSH...
    std::string version;    // 1.18.0, 8.2p1...
    std::string cpe;        // cpe:/a:igor_sysoev:nginx:1.18.0
    bool is_http = false;   // помечается эвристикой (см. ports_module)
    std::string scheme;     // "http" или "https", заполняется если is_http == true
};

// Одна найденная уязвимость / CVE
struct Finding {
    std::string template_id;  // id проверки, напр. CVE-2021-41773
    std::string name;
    std::string severity;     // info/low/medium/high/critical
    std::string matched_at;   // URL или host:port, куда пришёлся хит
    std::string cve_id;       // вытащенный CVE-ID, если есть (может совпадать с template_id)
};

// Один найденный путь / страница
struct WebPath {
    std::string url;
    int status_code = 0;
    long long content_length = -1;
};

// Итоговый агрегированный результат по одной цели
struct ScanResult {
    std::string target_input;   // как задал пользователь
    std::string resolved_ip;    // куда резолвится

    std::vector<Port> ports;
    std::vector<Finding> findings;
    std::vector<WebPath> paths;

    // Нефатальные предупреждения/ошибки модулей (хост не ответил, бинарь не найден,
    // таймаут, вордлист не найден и т.п.). В обычном (не --verbose) режиме это
    // единственное место, куда попадают такие сообщения — печатаются в report.txt.
    std::vector<std::string> notes;

    std::mutex mtx; // защита при параллельном заполнении разными модулями

    void add_note(std::string note) {
        std::lock_guard<std::mutex> lock(mtx);
        notes.push_back(std::move(note));
    }

    ScanResult() = default;
    ScanResult(const ScanResult&) = delete;
    ScanResult& operator=(const ScanResult&) = delete;
};

} // namespace scanner

#include "aggregator.h"
#include <nlohmann/json.hpp>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <map>
#include <ctime>

namespace scanner {

using json = nlohmann::json;

namespace {

constexpr size_t W1 = 36; // PORTS
constexpr size_t W2 = 46; // CVE / INJECTION
constexpr size_t W3 = 54; // PAGES / STATUS CODES

int severity_rank(const std::string& sev) {
    static const std::map<std::string, int> order = {
        {"critical", 5}, {"high", 4}, {"medium", 3}, {"low", 2}, {"info", 1}, {"unknown", 0}
    };
    auto it = order.find(sev);
    return it == order.end() ? 0 : it->second;
}

// Число unicode-кодпоинтов в UTF-8 строке (для корректного выравнивания колонок,
// даже если в ячейке случайно окажется кириллица).
size_t utf8_len(const std::string& s) {
    size_t len = 0;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t adv = 1;
        if ((c & 0x80) == 0x00) adv = 1;
        else if ((c & 0xE0) == 0xC0) adv = 2;
        else if ((c & 0xF0) == 0xE0) adv = 3;
        else if ((c & 0xF8) == 0xF0) adv = 4;
        i += adv;
        ++len;
    }
    return len;
}

std::string pad_right(const std::string& s, size_t width) {
    size_t len = utf8_len(s);
    if (len >= width) return s;
    return s + std::string(width - len, ' ');
}

// Режет одну "сырую" строку на несколько строк шириной не более `width`,
// стараясь рвать по пробелам; слишком длинные без-пробельные токены (напр. длинные
// URL) режутся жёстко по ширине.
std::vector<std::string> wrap_text(const std::string& text, size_t width) {
    std::vector<std::string> out;
    if (text.empty()) { out.push_back(""); return out; }

    std::istringstream words(text);
    std::string word, line;
    while (words >> word) {
        while (utf8_len(word) > width) {
            // жёсткий разрыв длинного токена (напр. очень длинный URL/путь)
            if (!line.empty()) { out.push_back(line); line.clear(); }
            out.push_back(word.substr(0, width));
            word = word.substr(std::min(width, word.size()));
        }
        if (line.empty()) {
            line = word;
        } else if (utf8_len(line) + 1 + utf8_len(word) <= width) {
            line += " " + word;
        } else {
            out.push_back(line);
            line = word;
        }
    }
    if (!line.empty() || out.empty()) out.push_back(line);
    return out;
}

// Оборачивает несколько уже логически разбитых "сырых" строк (напр. заголовок
// находки + отдельная строка с URL) в единый блок, каждая сырая строка
// заворачивается по ширине независимо, порядок сохраняется.
std::vector<std::string> wrap_block(const std::vector<std::string>& raw_lines, size_t width) {
    std::vector<std::string> out;
    for (const auto& rl : raw_lines) {
        auto wrapped = wrap_text(rl, width);
        out.insert(out.end(), wrapped.begin(), wrapped.end());
    }
    return out;
}

std::string format_port_raw(const Port& p) {
    std::ostringstream oss;
    oss << p.number << "/" << p.protocol;
    if (!p.service.empty()) oss << " " << p.service;
    if (!p.product.empty()) oss << " " << p.product;
    if (!p.version.empty()) oss << " " << p.version;
    if (p.is_http) oss << " [" << p.scheme << "]";
    return oss.str();
}

std::string format_path_raw(const WebPath& wp) {
    std::ostringstream oss;
    oss << "[" << wp.status_code << "] " << wp.url;
    if (wp.content_length >= 0) oss << " (" << wp.content_length << " b)";
    return oss.str();
}

// Собирает блоки (каждый — 1+ строк) для колонки и сплющивает их в единый список
// строк. Пустая строка-разделитель вставляется между элементами только если хотя
// бы один из соседних блоков многострочный — иначе длинные списки из коротких
// однострочных записей (напр. сотни найденных страниц) не раздуваются вдвое.
std::vector<std::string> flatten_blocks(const std::vector<std::vector<std::string>>& blocks,
                                          const std::string& empty_msg) {
    std::vector<std::string> lines;
    if (blocks.empty()) {
        lines.push_back(empty_msg);
        return lines;
    }
    for (size_t i = 0; i < blocks.size(); ++i) {
        for (const auto& l : blocks[i]) lines.push_back(l);
        if (i + 1 < blocks.size()) {
            bool this_multi = blocks[i].size() > 1;
            bool next_multi = blocks[i + 1].size() > 1;
            if (this_multi || next_multi) lines.push_back("");
        }
    }
    return lines;
}

std::string fmt_time(std::chrono::system_clock::time_point tp) {
    std::time_t t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm{};
    localtime_r(&t, &tm);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

} // namespace

void write_report(const ScanResult& result, const ScanMeta& meta, std::ostream& out) {
    const size_t total_width = W1 + 3 + W2 + 3 + W3;

    out << std::string(total_width, '=') << "\n";
    out << "                                   YUSCAN REPORT\n";
    out << std::string(total_width, '=') << "\n";
    out << "Target      : " << result.target_input;
    if (!result.resolved_ip.empty() && result.resolved_ip != result.target_input) {
        out << "  (" << result.resolved_ip << ")";
    }
    out << "\n";
    out << "Level       : " << meta.level << " — " << meta.level_desc << "\n";
    out << "Started     : " << fmt_time(meta.started_at) << "\n";
    out << "Finished    : " << fmt_time(meta.finished_at) << "\n";
    out << "Duration    : " << [&] {
        long long s = meta.duration.count();
        std::ostringstream d;
        d << std::setfill('0') << std::setw(2) << (s / 3600) << ":"
          << std::setfill('0') << std::setw(2) << ((s % 3600) / 60) << ":"
          << std::setfill('0') << std::setw(2) << (s % 60);
        return d.str();
    }() << "\n";

    // ---- Сводка находок по severity ----
    std::map<std::string, int> sev_counts;
    for (const auto& f : result.findings) sev_counts[f.severity]++;
    out << "Findings    : total " << result.findings.size();
    for (const char* sev : {"critical", "high", "medium", "low", "info"}) {
        auto it = sev_counts.find(sev);
        if (it != sev_counts.end()) out << "  " << sev << "=" << it->second;
    }
    out << "\n";
    out << "Ports open  : " << result.ports.size() << "   Pages found: " << result.paths.size() << "\n";
    out << std::string(total_width, '=') << "\n";

    // ---- Примечания / предупреждения (хост недоступен, бинарь не найден и т.п.) ----
    if (!result.notes.empty()) {
        out << "\nNOTES:\n";
        for (const auto& n : result.notes) out << "  - " << n << "\n";
    }
    out << "\n";

    // ---- Три колонки ----
    std::vector<std::vector<std::string>> port_blocks;
    for (const auto& p : result.ports) {
        port_blocks.push_back(wrap_text(format_port_raw(p), W1));
    }

    std::vector<Finding> findings = result.findings;
    std::sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
        return severity_rank(a.severity) > severity_rank(b.severity);
    });
    std::vector<std::vector<std::string>> finding_blocks;
    for (const auto& f : findings) {
        std::vector<std::string> raw;
        std::ostringstream head;
        head << "[" << f.severity << "] " << f.name;
        if (!f.cve_id.empty()) head << " (" << f.cve_id << ")";
        raw.push_back(head.str());
        if (!f.matched_at.empty()) raw.push_back("  -> " + f.matched_at);
        finding_blocks.push_back(wrap_block(raw, W2));
    }

    std::vector<std::vector<std::string>> path_blocks;
    for (const auto& wp : result.paths) {
        path_blocks.push_back(wrap_text(format_path_raw(wp), W3));
    }

    auto lines1 = flatten_blocks(port_blocks, "ничего не найдено");
    auto lines2 = flatten_blocks(finding_blocks, "ничего не найдено");
    auto lines3 = flatten_blocks(path_blocks, "ничего не найдено");

    out << pad_right("PORTS (" + std::to_string(result.ports.size()) + ")", W1) << " | "
        << pad_right("CVE / INJECTION (" + std::to_string(result.findings.size()) + ")", W2) << " | "
        << pad_right("PAGES / STATUS CODES (" + std::to_string(result.paths.size()) + ")", W3) << "\n";
    out << std::string(W1, '-') << "-+-" << std::string(W2, '-') << "-+-" << std::string(W3, '-') << "\n";

    size_t rows = std::max({lines1.size(), lines2.size(), lines3.size()});
    for (size_t i = 0; i < rows; ++i) {
        std::string c1 = i < lines1.size() ? lines1[i] : "";
        std::string c2 = i < lines2.size() ? lines2[i] : "";
        std::string c3 = i < lines3.size() ? lines3[i] : "";
        out << pad_right(c1, W1) << " | " << pad_right(c2, W2) << " | " << c3 << "\n";
    }

    out << std::string(total_width, '=') << "\n";
}

std::string to_json(const ScanResult& result, const ScanMeta& meta) {
    json j;
    j["target"] = result.target_input;
    j["resolved_ip"] = result.resolved_ip;
    j["level"] = meta.level;
    j["level_description"] = meta.level_desc;
    j["started_at"] = fmt_time(meta.started_at);
    j["finished_at"] = fmt_time(meta.finished_at);
    j["duration_seconds"] = meta.duration.count();

    j["ports"] = json::array();
    for (const auto& p : result.ports) {
        j["ports"].push_back({
            {"port", p.number}, {"protocol", p.protocol}, {"state", p.state},
            {"service", p.service}, {"product", p.product}, {"version", p.version},
            {"cpe", p.cpe}, {"is_http", p.is_http}, {"scheme", p.scheme}
        });
    }

    j["findings"] = json::array();
    for (const auto& f : result.findings) {
        j["findings"].push_back({
            {"template_id", f.template_id}, {"name", f.name}, {"severity", f.severity},
            {"matched_at", f.matched_at}, {"cve_id", f.cve_id}
        });
    }

    j["paths"] = json::array();
    for (const auto& wp : result.paths) {
        j["paths"].push_back({
            {"url", wp.url}, {"status_code", wp.status_code}, {"content_length", wp.content_length}
        });
    }

    j["notes"] = result.notes;

    return j.dump(2);
}

} // namespace scanner

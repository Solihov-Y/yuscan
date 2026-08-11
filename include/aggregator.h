#pragma once
#include "target.h"
#include <string>
#include <chrono>
#include <ostream>

namespace scanner {

// Метаданные скана, не относящиеся к самим находкам, но нужные в отчёте.
struct ScanMeta {
    int level = 0;
    std::string level_desc;
    std::chrono::system_clock::time_point started_at;
    std::chrono::system_clock::time_point finished_at;
    std::chrono::seconds duration{0};
};

// Пишет итоговый отчёт в трёх колонках (порты | CVE/инъекции | страницы+коды ответа)
// в переданный поток (обычно — открытый std::ofstream на report.txt).
void write_report(const ScanResult& result, const ScanMeta& meta, std::ostream& out);

// Сериализует результат + метаданные в JSON-строку (для --json).
std::string to_json(const ScanResult& result, const ScanMeta& meta);

// Пишет самодостаточный HTML-отчёт (инлайн CSS, без внешних CDN — пентест-машины
// часто без интернета) в переданный поток (для --html).
void write_html_report(const ScanResult& result, const ScanMeta& meta, std::ostream& out);

} // namespace scanner

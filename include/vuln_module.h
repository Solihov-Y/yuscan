#pragma once
#include "target.h"
#include "options.h"
#include <vector>
#include <string>

namespace scanner {

// Прогоняет детект уязвимостей по списку HTTP(S)-URL (обычно построенных из
// открытых портов + хостнейма и IP цели) и пишет найденные срабатывания
// в result.findings (thread-safe).
bool run_vuln_scan(const std::vector<std::string>& http_urls, ScanResult& result, const ScanOptions& opts);

} // namespace scanner

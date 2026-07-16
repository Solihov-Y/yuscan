#pragma once
#include "target.h"
#include "options.h"

namespace scanner {

// Разведка портов и сервисов на target: парсит открытые порты и сервисы
// прямо в result.ports (thread-safe запись через result.mtx), а также
// определяет result.resolved_ip.
// Возвращает false только при фатальной ошибке запуска (не найден бинарь и т.п.).
bool run_port_scan(const std::string& target, ScanResult& result, const ScanOptions& opts);

} // namespace scanner

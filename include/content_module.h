#pragma once
#include "target.h"
#include "options.h"

namespace scanner {

// Перебор путей/страниц против одного базового URL, пишет найденные пути
// в result.paths (thread-safe). Вызывается по одному разу на каждый HTTP(S)-адрес.
bool run_content_scan(const std::string& base_url, ScanResult& result, const ScanOptions& opts);

} // namespace scanner

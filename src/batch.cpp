#include "batch.h"

#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cctype>

namespace scanner {

namespace {
std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}
} // namespace

std::vector<std::string> load_targets_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("не удалось открыть файл целей: " + path);
    }
    std::vector<std::string> targets;
    std::string line;
    while (std::getline(in, line)) {
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        targets.push_back(t);
    }
    return targets;
}

std::string sanitize_for_filename(const std::string& target) {
    std::string out;
    out.reserve(target.size());
    for (char c : target) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_') {
            out += c;
        } else {
            out += '_';
        }
    }
    return out.empty() ? "target" : out;
}

std::string derive_batch_path(const std::string& base_path, const std::string& target) {
    std::string suffix = "_" + sanitize_for_filename(target);
    size_t slash = base_path.find_last_of('/');
    size_t dot = base_path.find_last_of('.');
    // Расширением считаем только точку, стоящую ПОСЛЕ последнего слэша
    // (иначе путь вида "out.dir/report" сломает подстановку).
    if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
        return base_path + suffix;
    }
    return base_path.substr(0, dot) + suffix + base_path.substr(dot);
}

std::string default_state_path(const std::string& targets_file) {
    return targets_file + ".state";
}

std::set<std::string> load_completed_targets(const std::string& state_path) {
    std::set<std::string> done;
    std::ifstream in(state_path);
    if (!in) return done; // файла нет — это не ошибка, просто первый запуск
    std::string line;
    while (std::getline(in, line)) {
        std::string t = trim(line);
        if (!t.empty()) done.insert(t);
    }
    return done;
}

} // namespace scanner

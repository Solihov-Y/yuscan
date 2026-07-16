#include "scan_timer.h"

#include <iostream>
#include <sstream>
#include <iomanip>

namespace scanner {

std::string format_duration(std::chrono::seconds d) {
    long long total = d.count();
    long long h = total / 3600;
    long long m = (total % 3600) / 60;
    long long s = total % 60;
    std::ostringstream oss;
    oss << std::setfill('0') << std::setw(2) << h << ":"
        << std::setfill('0') << std::setw(2) << m << ":"
        << std::setfill('0') << std::setw(2) << s;
    return oss.str();
}

ScanTimer::ScanTimer(std::string target, int level, bool live_display)
    : target_(std::move(target)), level_(level), live_display_(live_display) {}

ScanTimer::~ScanTimer() {
    if (running_) stop();
}

void ScanTimer::start() {
    start_time_ = std::chrono::steady_clock::now();
    running_ = true;
    worker_ = std::thread(&ScanTimer::run, this);
}

void ScanTimer::run() {
    while (running_) {
        if (live_display_) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start_time_);
            std::cout << "\r[yuscan] " << target_ << " | уровень " << level_
                      << " | идёт скан... " << format_duration(elapsed) << std::flush;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

std::chrono::seconds ScanTimer::stop() {
    running_ = false;
    if (worker_.joinable()) worker_.join();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start_time_);
    if (live_display_) {
        // Стираем строку таймера (перезаписываем пробелами той же длины).
        std::cout << "\r" << std::string(80, ' ') << "\r" << std::flush;
    }
    return elapsed;
}

} // namespace scanner

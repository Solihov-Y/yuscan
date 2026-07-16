#pragma once
#include <string>
#include <chrono>
#include <thread>
#include <atomic>

namespace scanner {

// Живой индикатор времени в консоли во время скана. По умолчанию — единственное,
// что видно на экране, пока идёт скан (никакого другого вывода): одна
// перерисовывающаяся строка вида:
//   [yuscan] 10.10.145.225 | уровень 3 | идёт скан... 00:02:17
// Останавливается вызовом stop(), после чего можно напечатать финальную сводку.
//
// Если live_display == false (используется в --verbose, где на экран и так
// печатается диагностика стадий), таймер продолжает считать длительность,
// но ничего не рисует — иначе перезаписывающаяся строка таймера и обычные
// построчные логи будут наезжать друг на друга и превращаться в кашу.
class ScanTimer {
public:
    ScanTimer(std::string target, int level, bool live_display = true);
    ~ScanTimer();

    void start();
    // Возвращает итоговую длительность скана (с точностью до секунды).
    std::chrono::seconds stop();

private:
    void run();

    std::string target_;
    int level_;
    bool live_display_;
    std::chrono::steady_clock::time_point start_time_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};

// Форматирует секунды как HH:MM:SS.
std::string format_duration(std::chrono::seconds d);

} // namespace scanner

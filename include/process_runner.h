#pragma once
#include <string>
#include <vector>

namespace scanner {

struct ProcResult {
    int exit_code = -1;
    bool timed_out = false;
    std::string output; // stdout+stderr слиты (для парсинга нам нужен только stdout, см. run())
};

// Запускает бинарь с аргументами, ждёт максимум timeout_sec секунд.
// argv[0] должен быть именем/путём бинаря, дальше — аргументы (без экранирования шелла,
// т.к. используется execvp, а не system()/popen() — это важно для безопасности,
// таргет никогда не подставляется в строку шелла).
ProcResult run_process(const std::vector<std::string>& argv, int timeout_sec);

} // namespace scanner

#include "process_runner.h"

#include <unistd.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>
#include <cstring>
#include <chrono>
#include <vector>

namespace scanner {

ProcResult run_process(const std::vector<std::string>& argv, int timeout_sec) {
    ProcResult result;
    if (argv.empty()) return result;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        result.output = "pipe() failed";
        return result;
    }

    pid_t pid = fork();
    if (pid < 0) {
        result.output = "fork() failed";
        close(pipefd[0]);
        close(pipefd[1]);
        return result;
    }

    if (pid == 0) {
        // ---- child ----
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);

        std::vector<char*> c_argv;
        c_argv.reserve(argv.size() + 1);
        for (const auto& a : argv) c_argv.push_back(const_cast<char*>(a.c_str()));
        c_argv.push_back(nullptr);

        execvp(c_argv[0], c_argv.data()); // execvp: не парсит шелл-метасимволы, argv передаётся как есть
        _exit(127); // exec не удался (бинарь не найден и т.п.)
    }

    // ---- parent ----
    close(pipefd[1]);

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    std::string buffer;
    buffer.reserve(1 << 16);
    char chunk[4096];

    bool killed = false;
    while (true) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            kill(pid, SIGKILL);
            killed = true;
            // добираем то, что успело прийти, но не ждём долго
        }
        int remaining_ms = killed ? 200
            : static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remaining_ms < 0) remaining_ms = 0;

        struct pollfd pfd { pipefd[0], POLLIN, 0 };
        int pr = poll(&pfd, 1, remaining_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            // ничего не пришло за это окно
            if (killed) break; // уже убили и подождали доп. время — выходим
            continue; // ещё не дедлайн (маловероятно, но безопасно)
        }
        if (pfd.revents & (POLLIN | POLLHUP)) {
            ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
            if (n > 0) {
                buffer.append(chunk, n);
                continue;
            } else {
                break; // EOF — процесс закрыл stdout/stderr (обычно значит, что завершился)
            }
        }
    }

    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);

    result.output = std::move(buffer);
    result.timed_out = killed;
    if (WIFEXITED(status)) result.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) result.exit_code = -WTERMSIG(status);

    return result;
}

} // namespace scanner

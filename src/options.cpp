#include "options.h"
#include <stdexcept>

namespace scanner {

// ---------------------------------------------------------------------------
// Таблица уровней. Каждый уровень — согласованный набор параметров сразу для
// всех трёх стадий (разведка портов / детект уязвимостей / перебор путей),
// от "быстрая проверка" до "проверить вообще всё, что можно".
//
//  Level 1  ports: top-100     timing агрессивный, intensity 0     vuln: cve, только high/critical    content: выключен
//  Level 2  ports: top-1000    timing стандартный, intensity 2     vuln: cve+exposure, все severity    content: small, depth 1
//  Level 3  ports: top-1000    timing стандартный, дефолт intensity vuln: cve+exposure+misconfig        content: small, depth 1
//  Level 4  ports: 1-20000     timing стандартный, intensity 7     vuln: + default-logins/takeover/vuln content: medium, depth 2, +ext
//  Level 5  ports: 1-65535     timing стандартный, intensity 9, +скрипты  vuln: без фильтра (ВСЕ проверки) content: large, depth 3, +ext
// ---------------------------------------------------------------------------

void apply_level_preset(ScanOptions& opts) {
    switch (opts.level) {
        case 1:
            opts.top_ports = "100";
            opts.ports_timing = "-T5";
            opts.ports_version_intensity = 0;
            opts.ports_script_scan = false;
            opts.ports_timeout_sec = 60;

            opts.vuln_tags = "cve";
            opts.vuln_severity = "high,critical";
            opts.vuln_timeout_sec = 90;

            opts.skip_content_discovery = true; // уровень 1 — только порты + самые критичные CVE
            opts.paths_timeout_sec = 60;
            break;

        case 2:
            opts.top_ports = "1000";
            opts.ports_timing = "-T4";
            opts.ports_version_intensity = 2;
            opts.ports_script_scan = false;
            opts.ports_timeout_sec = 120;

            opts.vuln_tags = "cve,exposure";
            opts.vuln_severity = "info,low,medium,high,critical";
            opts.vuln_timeout_sec = 240;

            opts.skip_content_discovery = false;
            opts.wordlist = "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt";
            opts.paths_threads = 50;
            opts.paths_depth = 1;
            opts.paths_extensions = "";
            opts.paths_timeout_sec = 120;
            break;

        default: // 3 — сбалансированный дефолт
            opts.level = 3;
            opts.top_ports = "";        // "" ports + "" top_ports → топ-1000 портов (штатный дефолт)
            opts.ports_timing = "-T4";
            opts.ports_version_intensity = -1;
            opts.ports_script_scan = false;
            opts.ports_timeout_sec = 300;

            opts.vuln_tags = "cve,exposure,misconfig";
            opts.vuln_severity = "info,low,medium,high,critical";
            opts.vuln_timeout_sec = 600;

            opts.skip_content_discovery = false;
            opts.wordlist = "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt";
            opts.paths_threads = 50;
            opts.paths_depth = 1;
            opts.paths_extensions = "";
            opts.paths_timeout_sec = 300;
            break;

        case 4:
            opts.ports = "1-20000";
            opts.ports_timing = "-T4";
            opts.ports_version_intensity = 7;
            opts.ports_script_scan = false;
            opts.ports_timeout_sec = 600;

            opts.vuln_tags = "cve,exposure,misconfig,default-logins,takeover,vulnerability";
            opts.vuln_severity = "info,low,medium,high,critical";
            opts.vuln_timeout_sec = 1200;

            opts.skip_content_discovery = false;
            opts.wordlist = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt";
            opts.paths_threads = 75;
            opts.paths_depth = 2;
            opts.paths_extensions = "php,html,txt,bak,zip,config,env,js";
            opts.paths_timeout_sec = 600;
            break;

        case 5:
            opts.ports = "1-65535";
            opts.ports_timing = "-T4";
            opts.ports_version_intensity = 9;
            opts.ports_script_scan = true; // дефолтные скрипты — для максимума информации
            opts.ports_timeout_sec = 1800;

            opts.vuln_tags = "";        // без фильтра тегов = все доступные проверки
            opts.vuln_severity = "info,low,medium,high,critical";
            opts.vuln_timeout_sec = 3600;

            opts.skip_content_discovery = false;
            opts.wordlist = "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt";
            opts.paths_threads = 100;
            opts.paths_depth = 3;
            opts.paths_extensions = "php,html,htm,txt,bak,zip,tar,gz,config,env,js,json,xml,sql,old,backup,log";
            opts.paths_timeout_sec = 1800;
            break;
    }
}

std::string level_description(int level) {
    switch (level) {
        case 1: return "быстрый — только топ-100 портов и самые критичные CVE, без перебора путей";
        case 2: return "лёгкий — топ-1000 портов, CVE+exposure, лёгкий перебор путей";
        case 3: return "стандартный — топ-1000 портов, CVE+exposure+misconfig, перебор путей (small)";
        case 4: return "углублённый — порты 1-20000, расширенный набор проверок, перебор путей (medium) + рекурсия";
        case 5: return "максимальный — все 65535 портов, все доступные проверки, глубокий рекурсивный перебор путей (large)";
        default: return "неизвестный уровень";
    }
}

// ---------------------------------------------------------------------------
// Throttle-профили (v1.2.0). В отличие от уровня (который решает, СКОЛЬКО
// проверять), профиль решает, КАК БЫСТРО стучаться в цель — единая ручка на
// timing/threads/rate-limit сразу для nmap + nuclei + feroxbuster, вместо
// того чтобы дёргать три разных тайминга по отдельности.
// ---------------------------------------------------------------------------
void apply_throttle_profile(ScanOptions& opts, const std::string& profile) {
    if (profile.empty() || profile == "normal") {
        return; // ничего не меняем — остаётся то, что задал пресет уровня
    }
    if (profile == "stealth") {
        opts.ports_timing = "-T2";
        if (opts.paths_threads > 10) opts.paths_threads = 10;
        opts.paths_rate_limit = 5;   // feroxbuster: не больше 5 запросов/сек
        opts.vuln_rate_limit = 20;   // nuclei: не больше 20 запросов/сек
        opts.vuln_concurrency = 5;
        return;
    }
    if (profile == "aggressive") {
        opts.ports_timing = "-T5";
        if (opts.paths_threads < 100) opts.paths_threads = 100;
        opts.paths_rate_limit = 0;   // без лимита
        opts.vuln_rate_limit = 300;
        opts.vuln_concurrency = 50;
        return;
    }
    throw std::invalid_argument(
        "неизвестный --profile: \"" + profile + "\" (допустимо: stealth, normal, aggressive)");
}

} // namespace scanner

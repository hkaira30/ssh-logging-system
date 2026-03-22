/**
 * ssh_logger.cpp
 *
 * Tails /var/log/auth.log, logs SSH logins/failures to MySQL,
 * and alerts if an IP hits too many failures (brute-force check).
 *
 * Tested on Ubuntu 22.04 / WSL2. Expects ISO 8601 timestamps from systemd:
 *   2026-03-19T10:05:22.790728+00:00 LAPTOP sshd[1535]...
 *
 * Build:
 *   make
 *
 * Run:
 *   sudo ./ssh_logger
 */

#include "ssh_logger.hpp"

#include <iostream>
#include <fstream>
#include <regex>
#include <chrono>
#include <thread>
#include <csignal>
#include <cstring>
#include <unordered_map>

const std::string DB_HOST= "127.0.0.1";
const std::string DB_USER = "ssh_logger";
const std::string DB_PASS= "mydbpassword";
const std::string DB_NAME= "ssh_logs";
const unsigned int DB_PORT= 3306;
const int POLL_INTERVAL_MS = 500;

MYSQL* db_conn = nullptr;
volatile bool running = true;

void handle_signal(int) {
    std::cout << "\n Shutting down...\n";
    running=false;
}

// This function initializes and opens a MySQL connection using the credentials defined above.
bool db_connect() {
    db_conn = mysql_init(nullptr);
    if (!db_conn) {
        std::cerr << "ERROR : mysql_init failed\n";
        return false;
    }
    if (!mysql_real_connect(db_conn,
                            DB_HOST.c_str(), DB_USER.c_str(), DB_PASS.c_str(),
                            DB_NAME.c_str(), DB_PORT, nullptr, 0)) {
        std::cerr << "ERROR : DB connect: " << mysql_error(db_conn) << "\n";
        return false;
    }
    std::cout << "Connected to MySQL at " << DB_HOST << "\n";
    return true;
}

// This fucntion inserts a single login event into the login_attempts table.
bool db_insert(const LoginEvent& event) {
    if (!db_conn) {
        std::cerr << "ERROR : No active database connection\n";
        return false;
    }
    const char* query =
        "INSERT INTO login_attempts (login_time, username, result, ip_address) "
        "VALUES (?, ?, ?, ?)"; // to avoid SQL injection

    MYSQL_STMT* stmt = mysql_stmt_init(db_conn);
    if (!stmt) return false;

    if (mysql_stmt_prepare(stmt, query, strlen(query))) {
        std::cerr << "ERROR : Prepare: " << mysql_stmt_error(stmt) << "\n";
        mysql_stmt_close(stmt);
        return false;
    }

    MYSQL_BIND bind[4];
    memset(bind, 0, sizeof(bind));

    unsigned long ts_len = event.timestamp.size();
    unsigned long usr_len= event.username.size();
    unsigned long res_len = event.result.size();
    unsigned long ip_len = event.ip_address.size();

    bind[0].buffer_type=MYSQL_TYPE_STRING;
    bind[0].buffer = (void*)event.timestamp.c_str();
    bind[0].length = &ts_len;

    bind[1].buffer_type = MYSQL_TYPE_STRING;
    bind[1].buffer = (void*)event.username.c_str();
    bind[1].length = &usr_len;

    bind[2].buffer_type = MYSQL_TYPE_STRING;
    bind[2].buffer = (void*)event.result.c_str();
    bind[2].length = &res_len;

    bind[3].buffer_type = MYSQL_TYPE_STRING;
    bind[3].buffer = (void*)event.ip_address.c_str();
    bind[3].length= &ip_len;

    mysql_stmt_bind_param(stmt, bind);

    if (mysql_stmt_execute(stmt)) {
        std::cerr << "ERROR : Execute: " << mysql_stmt_error(stmt) << "\n";
        mysql_stmt_close(stmt);
        return false;
    }

    mysql_stmt_close(stmt);
    return true;
}

// It converts "2026-03-19T10:05:22.790728+00:00" to "2026-03-19 10:05:22".
std::string normalize_timestamp(const std::string& iso_ts) {
    if (iso_ts.size() < 19) return iso_ts;
    return iso_ts.substr(0, 10) + " " + iso_ts.substr(11, 8);
}

// It returns true if the line is an SSH login success or falure,
// and populates the event struct.
bool parse_line(const std::string& line, LoginEvent& event) {
    static const std::string ts = R"((\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[\d.+:Z-]*))";
    static const std::string host = R"(\S+)";
    static const std::string pid = R"(sshd\[\d+\]:\s+)";
    static const std::string user = R"((\S+))";
    static const std::string ip = R"(([\d.a-fA-F:]+))";

    static const std::regex re_success(ts + R"(\s+)" + host + R"(\s+)" + pid +
        R"(Accepted \S+ for )" + user + R"( from )" + ip);
    static const std::regex re_failure(ts + R"(\s+)" + host + R"(\s+)" + pid +
        R"(Failed \S+ for (?:invalid user )?)" + user + R"( from )" + ip);

    std::smatch m;

    if (std::regex_search(line, m, re_success)) {
        event.timestamp=normalize_timestamp(m[1]);
        event.username = m[2];
        event.ip_address = m[3];
        event.result= "SUCCESS";
        return true;
    }
    if (std::regex_search(line, m, re_failure)) {
        event.timestamp= normalize_timestamp(m[1]);
        event.username = m[2];
        event.ip_address = m[3];
        event.result = "FAILURE";
        return true;
    }

    return false;
}

// This function watches the log file for new lines, parses each one, saves it to
// the database, and prints an alert if an IP crosses the brute-force threshold.
void monitor_log(const std::string& log_path) {
    std::ifstream file(log_path);
    if (!file.is_open()) {
        std::cerr << "ERROR : Cannot open log file: " << log_path << "\n";
        return;
    }

    file.seekg(0, std::ios::end);
    std::streampos last_pos = file.tellg();

    std::cout << "Monitoring: " << log_path << "\n";
    std::cout << "Waiting for SSH events...\n";

    static std::unordered_map<std::string, int> fail_count;
    const int BRUTE_FORCE_THRESHOLD = 10;

    std::string line;
    while (running) {
        if (file.eof()) {
            file.clear();
        }

        file.seekg(0, std::ios::end);
        std::streampos cur_pos = file.tellg();

        if (cur_pos > last_pos) {
            file.seekg(last_pos);
            while (running && std::getline(file, line)) {
                if (!file.eof()) {
                    last_pos = file.tellg();
                }
                LoginEvent event;
                if (parse_line(line, event)) {
                    std::cout << "EVENT : " << event.result
                              << " | " << event.username
                              << " | " << event.ip_address
                              << " | " << event.timestamp << "\n";

                    if (event.result == "FAILURE") {
                        if (++fail_count[event.ip_address] >= BRUTE_FORCE_THRESHOLD)
                            std::cerr << "\n>> ALERT : Brute-force suspected from: "
                                      << event.ip_address << "\n\n";
                    }

                    if (!db_insert(event))
                        std::cerr << "Warning : Failed to insert event into DB\n";
                }
            }
            file.clear();
            if (last_pos < cur_pos) {
                last_pos = cur_pos;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(POLL_INTERVAL_MS));
    }
}

#ifndef UNIT_TESTING
int main(int argc, char* argv[]) {
    std::signal(SIGINT,  handle_signal);   // handle Ctrl+C
    std::signal(SIGTERM, handle_signal);   // handle kill / system shutdown

    std::string log_path;
    if (argc >= 2) {
        log_path = argv[1];
        std::cout << "Using log path: " << log_path << "\n";
    } else {
        // Default for Ubuntu 22.04 / WSL2
        log_path = "/var/log/auth.log";
        std::ifstream f(log_path);
        if (!f.good()) {
            std::cerr << "ERROR : Could not open " << log_path << "\n"
                      << "        Pass the path manually: ./ssh_logger /path/to/auth.log\n";
            return 1;
        }
        std::cout << "Using default log path: " << log_path << "\n";
    }

    if (!db_connect()) {
        std::cerr << "ERROR : Cannot connect to MySQL. Check config at the top of ssh_logger.cpp\n";
        return 1;
    }

    monitor_log(log_path);

    if (db_conn) {
        mysql_close(db_conn);
        db_conn = nullptr;
    }
    std::cout << "SSH logger stopped.\n";
    return 0;
}
#endif
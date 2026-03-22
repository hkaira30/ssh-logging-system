#pragma once

#include <string>
#include <mysql/mysql.h>

// Global variables
extern MYSQL* db_conn;
extern volatile bool running;

// Data types
struct LoginEvent {
    std::string timestamp;
    std::string username;
    std::string ip_address;
    std::string result;
};

// Signal handler
void handle_signal(int);

// Database
bool db_connect();
bool db_insert(const LoginEvent& event);

// Parsing
std::string normalize_timestamp(const std::string& iso_ts);
bool parse_line(const std::string& line, LoginEvent& event);

// Log monitoring
void monitor_log(const std::string& log_path);
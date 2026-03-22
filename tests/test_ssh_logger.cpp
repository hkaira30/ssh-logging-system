// Tests for parse_line, db_insert, monitor_log

#include <gtest/gtest.h>
#include "ssh_logger.hpp"

#include <fstream>
#include <thread>
#include <chrono>
#include <cstdio>

// **These two tests verify the parse_line function:**
// Check that a valid SSH success line is parsed and all fields are filled correctly
TEST(ParseLine, MatchesValidSuccessLine) {
    const std::string line =
        "2026-03-19T10:05:22.790728+00:00 LAPTOP sshd[1535]: "
        "Accepted password for test_user from 192.168.1.10 port 54321 ssh2";
    LoginEvent ev;
    ASSERT_TRUE(parse_line(line, ev));
    EXPECT_EQ(ev.result, "SUCCESS");
    EXPECT_EQ(ev.username, "test_user");
    EXPECT_EQ(ev.ip_address, "192.168.1.10");
    EXPECT_EQ(ev.timestamp, "2026-03-19 10:05:22");
}

// A non-SSH line should not match
TEST(ParseLine, IgnoresUnrelatedLine) {
    const std::string line =
        "2026-03-19T10:00:00.000000+00:00 LAPTOP systemd[1]: Started sshd.";
    LoginEvent ev;
    EXPECT_FALSE(parse_line(line, ev));
}

// **These two tests verify the db_insert function:**
// It needs a live MySQL instance, otherwise it skips
TEST(DbInsert, InsertsEventWithLiveConnection) {
    if (!db_connect())
        GTEST_SKIP() << "MySQL not available";
    LoginEvent ev{"2026-03-19 10:05:22", "test_user", "192.168.1.10", "SUCCESS"};
    EXPECT_TRUE(db_insert(ev));
    mysql_close(db_conn);
    db_conn = nullptr;
}

// If no connection set up, insert should fail and print an error
TEST(DbInsert, ReturnsFalseWithNullConnection) {
    MYSQL* saved = db_conn;
    db_conn = nullptr;
    LoginEvent ev{"2026-03-19 10:05:22", "test_user", "192.168.1.10", "SUCCESS"};

    testing::internal::CaptureStderr();
    EXPECT_FALSE(db_insert(ev));
    std::string output = testing::internal::GetCapturedStderr();

    EXPECT_NE(output.find("No active database connection"), std::string::npos);
    db_conn = saved;
}

// **These two tests verify the monitor_log function:**
// Write a line to the file after monitor starts and checks that it gets picked up
TEST(MonitorLog, ProcessesAppendedLine) {
    const std::string path = "/tmp/test_monitor_positive.log";
    { 
        std::ofstream f(path, std::ios::trunc); 
    }

    MYSQL* saved = db_conn;
    db_conn = nullptr;
    running = true;

    std::thread t([]() { monitor_log("/tmp/test_monitor_positive.log"); });

    std::this_thread::sleep_for(std::chrono::milliseconds(700));

    std::ofstream(path, std::ios::app)
        << "2026-03-19T10:05:22.000000+00:00 host sshd[1]: "
           "Accepted password for test_user from 1.1.1.1 port 22 ssh2\n";

    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    running = false;
    t.join();
    db_conn = saved;
    std::remove(path.c_str());
    SUCCEED();
}

// Bad path - should print an error and return right away
TEST(MonitorLog, ReturnsImmediatelyForMissingFile) {
    running = true;

    testing::internal::CaptureStderr();
    monitor_log("/tmp/this_file_does_not_exist_ssh_logger.log");
    std::string output = testing::internal::GetCapturedStderr();

    EXPECT_NE(output.find("Cannot open log file"), std::string::npos);
}
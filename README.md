# SSH Logging System

Watches your SSH log file and saves every login attempt to a MySQL database. If an IP fails 5 times, it prints a brute-force warning to the terminal.

Tested on Ubuntu 22.04 and WSL2.

---

## Requirements

- g++ (C++17)
- MySQL server
- `libmysqlclient-dev`
- gtest (for unit testing)

```bash
sudo apt install g++ mysql-server libmysqlclient-dev libgtest-dev
```

---

## Database setup

Run the schema file once to create the database, table, and user:

```bash
sudo mysql < sql/schema.sql
```

That's all you need to do on the database side. It creates a dedicated `ssh_logger` user with just enough permissions to insert and read rows.

---

## Build

```bash
make
```

Produces `ssh_logger` and `test_ssh_logger` in the current directory. 

---

## Run

```bash
sudo mysql < sql/schema.sql #to create the DB
sudo ./ssh_logger #to run the script
sudo ./test_ssh_logger #to run the unit tests
```

By default it reads from `/var/log/auth.log`, which is the standard location on Ubuntu and Debian. On CentOS or RHEL, SSH logs go to `/var/log/secure`. Hence, pass it as an argument like below:

```bash
sudo ./ssh_logger /var/log/secure
```

Once running, you'll see live output like this:

```
Connected to MySQL at 127.0.0.1
Monitoring: /var/log/auth.log
Waiting for SSH events...
EVENT : FAILURE | helen | 192.168.1.45 | 2026-03-19 10:05:22
EVENT : SUCCESS | rajesh | 10.0.0.3    | 2026-03-19 10:06:01
EVENT : FAILURE | nidhi | 192.168.1.45 | 2026-03-19 10:05:22
...
ALERT : Brute-force suspected from: 192.168.1.45
```

Hit `Ctrl+C` to stop. It handles the signal cleanly and closes the database connection before exiting.

---

## Checking the data

Once events are being logged, you can run the below command to open the `ssh_logs` database in the MySQL command line as root:

```bash
sudo mysql ssh_logs
```

And then query the table directly to see the log entries in the database:

```sql
-- see the latest attempts
mysql> SELECT * FROM login_attempts; 
```

---

## Configuration

If you need to change the database host, credentials, or port, it's all at the top of `src/ssh_logger.cpp`:

```cpp
const std::string DB_HOST = "127.0.0.1";
const std::string DB_USER = "ssh_logger";
const std::string DB_PASS = "mydbpassword";
const std::string DB_NAME = "ssh_logs";
const unsigned int DB_PORT = 3306;
```

---

## Handling large log files
The script reads the log file incrementally (only new lines since the last position) rather than loading the whole file into memory, so it stays efficient even if the log grows to millions of lines during a brute-force attack.

---

## Project layout
```
.
├── src/
│   ├── ssh_logger.cpp      # main program
│   └── ssh_logger.hpp      # header file
├── sql/
│   └── schema.sql          # run once to set up the database
├── tests/
│   └── test_ssh_logger.cpp # unit tests for parse_line, db_insert, monitor_log
├── simulate_ssh.sh         # shell script to simulate SSH login events
└── Makefile
```

---

## Unit Test Procedure

**ParseLine/MatchesValidSuccessLine** — verifies that a valid SSH login line is correctly parsed into username, IP, timestamp and result fields.

**ParseLine/IgnoresUnrelatedLine** — verifies that a non-SSH syslog line is ignored and returns no match.

**DbInsert/InsertsEventWithLiveConnection** — verifies that a login event is successfully inserted into the database when a live MySQL connection is available.

**DbInsert/ReturnsFalseWithNullConnection** — verifies that db_insert fails gracefully when no database connection is set up.

**MonitorLog/ProcessesAppendedLine** — verifies that a line written to the log file after the monitor starts is picked up and processed.

**MonitorLog/ReturnsImmediatelyForMissingFile** — verifies that monitor_log exits immediately without blocking when given a non-existent file path.

## Future Roadmap:

**Banning the attacker IPs** — Right now it only warns. The next step would be to block/ban the attacker IP when the threshold is crossed.

**Shutdown / out-of-sync problem** — When the daemon restarts (due to a crash or power-off), it skips everything that was added in the log file while it was down. The fix is to save the last read position to a file before shutting down and resume from there on startup.

**Multi-OS log support** — The log path is hardcoded to /var/log/auth.log, which only works on Ubuntu/WSL. CentOS/RHEL use /var/log/secure, and some newer systems don't write a log file at all. The idea is to auto-detect the right source at startup rather than making the user pass it manually.

**Remote alerting** — An email notification on brute-force alerts would make this actually useful in a real environment.

---

## Demo Video:
[SSH Logging System Demo Video](https://drive.google.com/file/d/1lb96NmS3ZzIlwMlUHBXMDxHXrnZhhkYY/view?usp=drive_link)

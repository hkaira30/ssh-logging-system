-- SSH Logger Database Setup
-- Run with: sudo mysql < sql/schema.sql

CREATE DATABASE IF NOT EXISTS ssh_logs;
USE ssh_logs;

-- Table to store all SSH login attempts
CREATE TABLE IF NOT EXISTS login_attempts (
    id INT NOT NULL AUTO_INCREMENT,
    login_time DATETIME NOT NULL,
    username VARCHAR(64) NOT NULL,
    result VARCHAR(10) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    PRIMARY KEY (id)
);

-- Create a user for the logger program
CREATE USER IF NOT EXISTS 'ssh_logger'@'localhost' IDENTIFIED BY 'mydbpassword';
GRANT INSERT, SELECT ON ssh_logs.* TO 'ssh_logger'@'localhost';
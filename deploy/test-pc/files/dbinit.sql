-- Test database for the backend API (test-pc).   Install: mariadb < dbinit.sql
CREATE DATABASE IF NOT EXISTS ppdb;
CREATE USER IF NOT EXISTS 'ppapp'@'localhost' IDENTIFIED BY 'ppapp';
GRANT ALL ON ppdb.* TO 'ppapp'@'localhost';
CREATE TABLE IF NOT EXISTS ppdb.items (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(100));
INSERT INTO ppdb.items (name) SELECT 'gold ring 22k' FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM ppdb.items);
INSERT INTO ppdb.items (name) SELECT 'silver chain' FROM DUAL WHERE (SELECT COUNT(*) FROM ppdb.items) < 2;

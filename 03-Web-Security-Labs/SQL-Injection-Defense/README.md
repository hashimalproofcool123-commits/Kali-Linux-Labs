SQL Injection Detection and Prevention Using PHP

1. Project Overview

This project demonstrates how SQL Injection vulnerabilities work and how to prevent them using PHP Prepared Statements.

The practical exercises were performed in a local DVWA (Damn Vulnerable Web Application) environment running with Docker on Kali Linux.

2. Lab Environment

* Operating System: Kali Linux
* Web Application: DVWA
* Container Platform: Docker Compose
* Database: MariaDB
* Programming Language: PHP
* Security Level: Low (for controlled testing)
* Local URL: http://localhost:4280

3. Vulnerability Identification

The original PHP code directly inserted user input into an SQL query:

$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";

This allowed malicious input to change the intended SQL query.

4. SQL Injection Testing

Normal input:

1

Result: The application displayed the first user’s information.

Test payload (local lab only):

1' OR '1'='1' #

Result before the fix: Multiple users’ records were displayed.

5. Security Fix

The vulnerable query was replaced with a Prepared Statement:

$query = "SELECT first_name, last_name FROM users WHERE user_id = ?";
$stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query);
mysqli_stmt_bind_param($stmt, "i", $id);
mysqli_stmt_execute($stmt);
mysqli_stmt_bind_result($stmt, $first, $last);

Input validation was also implemented:

$id = isset($_REQUEST['id'])
    ? filter_var($_REQUEST['id'], FILTER_VALIDATE_INT)
    : false;

Output escaping was added using htmlspecialchars().

6. Verification

PHP syntax was checked using:

php -l vulnerabilities/sqli/source/low.php

Result:

No syntax errors detected

The Docker container was rebuilt:

sudo docker compose up -d --build dvwa

Both DVWA and MariaDB containers were confirmed running.

7. Final Results

Test	Result
Normal input (1)	Successful
SQL Injection payload	Rejected
PHP syntax check	Passed
Docker rebuild	Successful

Conclusion: Prepared Statements and input validation successfully prevented the tested SQL Injection payload in the MySQL/MariaDB branch.

8. Lessons Learned

* Understanding SQL Injection vulnerabilities.
* Identifying insecure SQL queries.
* Using PHP Prepared Statements.
* Validating user input.
* Escaping output with htmlspecialchars().
* Testing and verifying security fixes.

9. Ethical Notice

All tests were performed in a local DVWA lab environment for educational purposes. Never test systems without explicit authorization.

Scope: This modification protects the MySQL/MariaDB branch of the DVWA SQL Injection Low module. The SQLite branch was not modified or tested.

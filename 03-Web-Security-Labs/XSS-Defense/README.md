XSS Defense Lab – DVWA

1. Overview

This project demonstrates Cross-Site Scripting (XSS) vulnerabilities and how to prevent them using secure output encoding.

The lab was performed locally using Damn Vulnerable Web Application (DVWA) on Kali Linux.

2. Lab Environment

* Operating System: Kali Linux
* Application: DVWA
* Deployment: Docker Compose
* Target URL: http://localhost:4280
* Security Level: Low

3. Types of XSS Tested

A. Reflected XSS

Reflected XSS occurs when user input is immediately returned by a web application without proper output encoding.

Test payload:

<script>alert('XSS Test')</script>

Result before defense:

* JavaScript executed in the browser.
* An alert box appeared.

B. Stored XSS

Stored XSS occurs when malicious input is saved in a database and executed when the stored content is displayed.

Test payload:

<script>alert('Stored XSS Test')</script>

Result before defense:

* The payload was stored in the Guestbook.
* JavaScript executed when the Guestbook displayed the message.

4. Reflected XSS Defense

File modified:

vulnerabilities/xss_r/source/low.php

Used PHP output encoding:

$name = htmlspecialchars(
    $_GET['name'],
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

This converts special HTML characters into safe HTML entities before displaying user input.

5. Stored XSS Defense

File modified:

dvwa/includes/dvwaPage.inc.php

Function modified:

dvwaGuestbook()

Applied output encoding to stored names and comments:

$name = htmlspecialchars(
    $row[0],
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);
$comment = htmlspecialchars(
    $row[1],
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

This protects both previously stored messages and new Guestbook entries when displayed.

6. Testing and Verification

After modifying the source code:

* PHP syntax checks completed successfully.
* Docker containers were rebuilt.
* Both containers were confirmed running.
* Reflected XSS payload displayed as plain text.
* Stored XSS payload displayed as plain text.
* No JavaScript alert was executed after the fixes.

7. Results

Vulnerability	Before Defense	After Defense
Reflected XSS	JavaScript executed	Displayed as text
Stored XSS	JavaScript executed	Displayed as text

8. Lessons Learned

* XSS can affect users when applications trust untrusted input.
* Stored XSS can persist in a database.
* Reflected XSS is returned directly in a web response.
* htmlspecialchars() helps prevent HTML/JavaScript execution in HTML text contexts.
* Output encoding must match the context where data is displayed.
* SQL escaping and XSS protection solve different security problems.

9. Ethical Notice

This project was conducted in a local DVWA training environment for educational purposes.

All testing was performed on an application controlled by the learner.

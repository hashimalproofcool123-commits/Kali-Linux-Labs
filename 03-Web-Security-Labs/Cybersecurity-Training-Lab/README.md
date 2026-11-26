Cybersecurity Training Lab

Project Overview

This project is a local web security training environment built using Kali Linux and Docker.

It provides a simple HTML page to understand basic web technologies and HTTP communication.

Tools Used

* Kali Linux
* Docker
* Nginx
* HTML
* Firefox
* cURL

Lab Objectives

* Understand how a local web server works.
* Learn basic HTTP responses.
* Practice using Docker containers.
* Understand basic HTML forms.
* Explore web security concepts in a safe environment.

Installation and Setup

Run the Docker container:

sudo docker run -d \
--name cyber-lab \
-p 127.0.0.1:8081:80 \
-v "$HOME/Cybersecurity-Lab":/usr/share/nginx/html:ro \
nginx:alpine

Open the browser:

http://localhost:8081

Test the HTTP response:

curl -I http://localhost:8081

Expected Result

The web server should return:

HTTP/1.1 200 OK

The training page should display:

Cybersecurity Lab

Security and Ethics

This project is designed for educational purposes only.

* Runs locally on the user’s machine.
* Does not collect or store passwords.
* Uses no real user credentials.
* All testing is performed in an authorized environment.

Author

Kali Linux Cybersecurity Learning Project

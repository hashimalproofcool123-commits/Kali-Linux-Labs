# Nmap Commands Reference

## 1. Check Nmap Version
    nmap --version

## 2. Scan Localhost
    nmap 127.0.0.1

## 3. Scan All TCP Ports
    nmap -p- 127.0.0.1

## 4. Service Version Detection
    nmap -sV -p 4280,40137 127.0.0.1

## 5. Check Listening Ports
    sudo ss -lntp

## 6. Identify a Process
    ps -fp 716

## 7. Identify Process Connections
    sudo lsof -Pan -p 716 -iTCP:40137

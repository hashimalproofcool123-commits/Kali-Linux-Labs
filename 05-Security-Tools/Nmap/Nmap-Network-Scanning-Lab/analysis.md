# Nmap Security Analysis

## 1. Scan Overview
The target was localhost (127.0.0.1).
Nmap discovered two open TCP ports during the full scan.

## 2. Port Analysis

### Port 4280
- State: Open
- Nmap service label: vrml-multi-use?
- Associated process: docker-proxy
- PID: 1458
- Analysis: This port is consistent with the locally published DVWA Docker service.

### Port 40137
- State: Open
- Nmap detection: Golang net/http server
- Associated process: containerd
- PID: 716
- Listening address: 127.0.0.1
- Analysis: The service responded like an HTTP server. Further investigation would be needed to identify its exact purpose.

## 3. Security Observations
- Both services were listening on the loopback address.
- The observed listeners were not bound to all network interfaces.
- Open ports should be investigated to understand their purpose.
- Nmap service detection is not always definitive.

## 4. Tools Used
- Nmap
- ss
- ps
- lsof
- Docker

## 5. Conclusion
This lab demonstrated how to discover TCP ports,
identify listening processes, and investigate services
on a local Kali Linux system.

All tests were performed on localhost.

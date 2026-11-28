# IP Scanner

A network scanner with a GUI and CLI, written in Python with no extra packages.

- Auto-detects your local network
- Accepts CIDR, IP ranges or a single IP
- Shows hostname, MAC address, ping time and common open ports
- Exports GUI results to CSV

Use it only on networks you own or have permission to scan.

## Run (Windows)

    py ip_scanner.py
    py ip_scanner.py --cli 192.168.1.0/24

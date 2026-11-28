# IP Scanner

A network scanner with a GUI and CLI, written in Python with no extra packages.

- Auto-detects your local network
- Accepts CIDR, IP ranges or a single IP
- Shows hostname, MAC address, ping time and open ports
- Scans common ports or a custom list such as `22,80,8000-8100` (up to 1,024)
- Exports GUI results to CSV

Use it only on networks you own or have permission to scan.

## Run (Windows)

    py ip_scanner.py
    py ip_scanner.py --cli 192.168.1.0/24
    py ip_scanner.py --cli 192.168.1.0/24 --ports 22,80,8000-8100

In the GUI, edit the **Ports** field. Untick **Scan ports** (or use `--no-ports`) to skip port scanning.

Hosts that do not answer ping are detected through ports 80, 443, 445, 22 and 3389, plus your own ports when the list has 20 or fewer. Long port lists take longer to scan.

# Basic Network Sniffer

A passive packet viewer built with Python, Scapy, Streamlit and Pandas.
Use it only on networks and devices you own or have explicit permission to monitor.

## Install and run

Needs Python 3.10 or newer. Open the `network-sniffer` folder in a terminal.

### Kali / Linux (also the VS Code terminal on Linux)
```bash
sudo apt update
sudo apt install -y python3-venv
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
sudo .venv/bin/python -m streamlit run app.py --server.address 127.0.0.1
```

### Windows (VS Code)
Install Python and [Npcap](https://npcap.com), then open VS Code with **Run as administrator**.
```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run app.py --server.address 127.0.0.1
```

Open http://localhost:8501. Choose your interface (`eth0`, `wlan0`), tick the permission box and press **Start Capture**.
`127.0.0.1` stops other devices on the network from opening your dashboard. Press Ctrl+C to quit.

## Generate test traffic
Replace `192.168.1.1` with your router's IP (`ip route` shows it on Linux).
```bash
ping -c 4 192.168.1.1                               # ICMP
echo "hello lab" | nc -u -w1 192.168.1.1 9999       # UDP with visible payload
curl http://example.com                             # TCP, HTTP first line
```

## Code sections
| Section | Purpose |
|---|---|
| Imports | Load libraries and report a missing one clearly |
| Settings | Memory limit, preview length, lab port, risky words |
| `safe_preview` | Hides payloads except lab port 9999, ICMP and the HTTP first line |
| `parse_packet` | Reads IP addresses, protocol, ports and size |
| `Capture` | Starts and stops background sniffing, counts packets, handles errors |
| User interface | Interface picker, permission checkbox and buttons |
| `live_view` | Refreshes metrics, table, chart and IP counts every second |

## Sample output (illustrative)
| No. | Source IP | Destination IP | Protocol | Src port | Dst port | Size | Payload preview |
|--|--|--|--|--|--|--|--|
| 1 | 192.168.1.10 | 192.168.1.1 | ICMP | - | - | 98 | ........ !"#$% |
| 2 | 192.168.1.10 | 192.168.1.1 | UDP | 51514 | 9999 | 52 | hello lab. |
| 3 | 192.168.1.10 | 203.0.113.5 | TCP | 40822 | 443 | 583 | [hidden, 517 bytes] |

## How it works (for the viva)
1. The network card receives frames.
2. Scapy reads a copy of them through a raw socket (Linux) or Npcap (Windows), which is why admin rights are needed.
3. Each packet is split into layers: Ethernet, IP, then TCP, UDP or ICMP.
4. The program takes the header fields and a restricted payload preview.
5. Pandas arranges the rows and Streamlit displays them.

**Likely questions**
- *Why is HTTPS unreadable?* TLS encrypts the payload, but IP addresses and ports stay visible.
- *Why don't I see other devices' traffic?* A switch or Wi-Fi network normally delivers only your own traffic and broadcasts to you.
- *Is it an attack tool?* No. It does not inject or spoof packets and saves nothing to disk.

## Limitations
- ARP and other non-IP frames are ignored.
- The word filter is a safeguard, not a guarantee. Use made-up test messages only.

## Troubleshooting
- **Permission denied:** use the `sudo` or Administrator command above.
- **No packets:** pick the correct interface.
- **Missing library:** run the install command again with the same `.venv`.

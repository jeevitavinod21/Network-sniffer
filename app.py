"""Basic Network Sniffer: a passive, lab-use packet viewer.
It only READS packets. It never sends, changes or saves them to disk.
"""
import threading
from collections import Counter, deque
from datetime import datetime

# 1. Import third-party libraries, with a friendly message if one is missing
try:
    import pandas as pd
    import streamlit as st
    from scapy.all import AsyncSniffer, ICMP, IP, IPv6, Raw, TCP, UDP, conf, get_if_list
except ImportError as error:
    raise SystemExit(f"Missing library: {error.name}. Run: pip install -r requirements.txt")

# 2. Settings
MAX_ROWS = 500      # only the newest packets are kept in memory
PREVIEW_BYTES = 40  # payload preview length
LAB_PORT = 9999     # port used for your own test messages
SENSITIVE = ("pass", "pwd", "user", "login", "token", "auth", "cookie", "key", "secret", "session")


def safe_preview(packet, protocol, sport, dport):
    """Show payload only for harmless lab traffic; hide everything else."""
    if Raw not in packet:
        return ""
    data = bytes(packet[Raw].load)
    hidden = f"[hidden, {len(data)} bytes]"
    is_http = protocol == "TCP" and 80 in (sport, dport) and data.startswith((b"GET ", b"HEAD ", b"HTTP/"))
    is_lab = LAB_PORT in (sport, dport)
    if not (is_http or is_lab or protocol == "ICMP"):
        return hidden
    if is_http:
        # First line only (no headers or cookies), and no ?query values
        line = data.split(b"\r\n")[0]
        if b"?" in line:
            line = line.split(b"?")[0] + b"?[removed]"
        data = line
    # Check the whole text for risky words before cutting it short
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    if any(word in text.lower() for word in SENSITIVE):
        return hidden
    return text[:PREVIEW_BYTES]


def parse_packet(packet):
    """Turn a Scapy packet into one table row. Returns None for non-IP packets."""
    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return None

    protocol, sport, dport = "Other", None, None
    if TCP in packet:
        protocol, sport, dport = "TCP", packet[TCP].sport, packet[TCP].dport
    elif UDP in packet:
        protocol, sport, dport = "UDP", packet[UDP].sport, packet[UDP].dport
    elif ICMP in packet or (IPv6 in packet and ip.nh == 58):  # 58 means ICMPv6
        protocol = "ICMP"

    return {
        "Time": datetime.now().strftime("%H:%M:%S"),
        "Source IP": ip.src,
        "Destination IP": ip.dst,
        "Protocol": protocol,
        "Source port": sport,
        "Destination port": dport,
        "Size (bytes)": len(packet),
        "Payload preview": safe_preview(packet, protocol, sport, dport),
    }


# 3. The capture engine. Scapy runs in a background thread so the page stays usable.
class Capture:
    def __init__(self):
        self.lock = threading.Lock()  # stops two threads editing data at once
        self.sniffer = None
        self.socket = None
        self.error = ""
        self.clear()

    def clear(self):
        with self.lock:
            self.rows = deque(maxlen=MAX_ROWS)
            self.total = 0
            self.protocols = Counter()

    def handle(self, packet):
        """Scapy calls this once for every captured packet."""
        row = parse_packet(packet)
        if row is None:
            return
        with self.lock:
            self.total += 1
            row = {"No.": self.total, **row}
            self.rows.append(row)
            self.protocols[row["Protocol"]] += 1

    def running(self):
        return bool(self.sniffer and self.sniffer.thread and self.sniffer.thread.is_alive())

    def start(self, interface):
        if self.running():
            return
        self.stop()
        self.error = ""
        try:
            # Opening the socket here makes permission errors show up immediately
            self.socket = conf.L2listen(iface=interface)
            # store=False: Scapy does not keep its own copy of the packets
            self.sniffer = AsyncSniffer(opened_socket=self.socket, prn=self.handle, store=False)
            self.sniffer.start()
        except PermissionError:
            self.error = "Permission denied. Use sudo (Linux) or run VS Code as Administrator (Windows)."
        except Exception as error:
            self.error = f"Could not start capture: {error}. On Windows, check that Npcap is installed."

    def stop(self):
        try:
            if self.running():
                self.sniffer.stop()
        except Exception as error:
            self.error = f"Problem while stopping: {error}"
        if self.socket:
            self.socket.close()
        self.sniffer = self.socket = None


# cache_resource keeps ONE capture object, even if the browser tab is refreshed
@st.cache_resource
def get_capture():
    return Capture()


# 4. User interface
st.set_page_config(page_title="Basic Network Sniffer", page_icon="📡", layout="wide")
st.title("📡 Basic Network Sniffer")
st.caption("Capture traffic only on networks and devices you own or have permission to monitor.")

capture = get_capture()
interfaces = get_if_list()
default = str(conf.iface)
interface = st.sidebar.selectbox(
    "Network interface", interfaces,
    index=interfaces.index(default) if default in interfaces else 0,
    disabled=capture.running(),
)
allowed = st.sidebar.checkbox("I have permission to monitor this network")

start_col, stop_col, clear_col = st.columns(3)
start_col.button("▶ Start Capture", type="primary", width="stretch",
                 disabled=not allowed or capture.running(),
                 on_click=capture.start, args=(interface,))
stop_col.button("⏹ Stop Capture", width="stretch",
                disabled=not capture.running(), on_click=capture.stop)
clear_col.button("Clear data", width="stretch", on_click=capture.clear)


# 5. Live area: this part alone refreshes every second
@st.fragment(run_every=1)
def live_view():
    if capture.error:
        st.error(capture.error)
    with capture.lock:  # take a consistent copy of the data
        rows, total, protocols = list(capture.rows), capture.total, dict(capture.protocols)

    a, b, c = st.columns(3)
    a.metric("Status", "Capturing" if capture.running() else "Stopped")
    b.metric("Total packets", total)
    c.metric("Protocols seen", len(protocols))

    if not rows:
        st.info("No packets yet. Tick the permission box, press Start, then try pinging your router.")
        return

    df = pd.DataFrame(rows)
    # Int64 keeps ports as whole numbers, even when some are empty (ICMP)
    df = df.astype({"Source port": "Int64", "Destination port": "Int64"})

    st.subheader("Live packets (newest first)")
    st.dataframe(df.iloc[::-1].head(100), hide_index=True, width="stretch")

    st.subheader("Protocol distribution")
    st.bar_chart(pd.Series(protocols, name="Packets"))

    left, right = st.columns(2)
    for column, name in ((left, "Source IP"), (right, "Destination IP")):
        column.subheader(f"Top {name}s")
        column.dataframe(df[name].value_counts().head(10), width="stretch")
    st.caption(f"Tables and IP counts use the latest {MAX_ROWS} packets.")


live_view()

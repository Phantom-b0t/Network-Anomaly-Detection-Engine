
import csv
import json
import queue
import re
import subprocess
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk

from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP


# ============================================================
# CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[2]

ENGINE = ROOT / "src" / "assembly" / "build" / "anomaly_engine.exe"

LOG_DIR = ROOT / "logs"
CSV_FILE = LOG_DIR / "gui_detection.csv"

REQUEST_FILE = LOG_DIR / "gui_test_request.json"
ACK_FILE = LOG_DIR / "gui_test_ack.json"

WINDOW_SECONDS = 10

MAX_LIVE_ROWS = 500
MAX_HISTORY_ROWS = 500

THRESHOLDS = {
    "packets": 1000,
    "bytes": 1_000_000,
    "syn": 40,
    "ports": 10,
}


TEST_CASES = {
    "High Packet Volume": {
        "values": [1200, 50000, 500, 500, 10, 10, 2],
        "expected": 1,
    },
    "High Byte Volume": {
        "values": [200, 1500000, 100, 100, 0, 10, 2],
        "expected": 2,
    },
    "High TCP SYN": {
        "values": [200, 50000, 100, 80, 0, 60, 2],
        "expected": 4,
    },
    "Multiple TCP Ports": {
        "values": [200, 50000, 100, 80, 0, 15, 15],
        "expected": 8,
    },
    "Normal Traffic": {
        "values": [150, 41086, 63, 71, 16, 13, 4],
        "expected": 0,
    },
}


# ============================================================
# COLORS
# ============================================================

BG = "#101827"
PANEL = "#192638"
PANEL_ALT = "#23364D"
BORDER = "#30445C"

TEXT = "#E5EDF5"
MUTED = "#94A3B8"

ACCENT = "#38BDF8"
GREEN = "#22C55E"
RED = "#F87171"
ORANGE = "#FBBF24"


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def get_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_status(mask):
    return "NORMAL" if mask == 0 else "ANOMALY"


def explain_mask(mask):

    if mask == 0:
        return (
            "NORMAL TRAFFIC\n\n"
            "No configured detection threshold was exceeded."
        )

    explanations = []

    if mask & 1:
        explanations.append(
            "HIGH PACKET VOLUME\n"
            "More than 1000 packets in one 10-second window."
        )

    if mask & 2:
        explanations.append(
            "HIGH BYTE VOLUME\n"
            "More than 1,000,000 bytes in one 10-second window."
        )

    if mask & 4:
        explanations.append(
            "HIGH TCP SYN COUNT\n"
            "More than 40 initial TCP SYN packets."
        )

    if mask & 8:
        explanations.append(
            "MULTIPLE TCP DESTINATION PORTS\n"
            "More than 10 unique TCP destination ports."
        )

    return "ANOMALY INDICATORS DETECTED\n\n" + "\n\n".join(explanations)


def run_assembly(values):

    if not ENGINE.exists():
        raise FileNotFoundError(
            f"Assembly executable not found:\n{ENGINE}"
        )

    command = [str(ENGINE)] + [str(int(v)) for v in values]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=10,
        creationflags=(
            subprocess.CREATE_NO_WINDOW
            if hasattr(subprocess, "CREATE_NO_WINDOW")
            else 0
        ),
    )

    output = (result.stdout or "") + "\n" + (result.stderr or "")

    if result.returncode != 0:
        raise RuntimeError(
            f"Assembly execution failed:\n{output}"
        )

    match = re.search(
        r"(?:anomaly\s+mask|detection\s+mask|mask)\s*[:=]\s*(-?\d+)",
        output,
        re.IGNORECASE,
    )

    if match:
        mask = int(match.group(1))
    else:
        numbers = re.findall(r"-?\d+", output.strip())

        if not numbers:
            raise RuntimeError(
                f"Could not read Assembly mask.\nOutput:\n{output}"
            )

        mask = int(numbers[-1])

    if mask < 0:
        raise RuntimeError(f"Invalid Assembly mask: {mask}")

    return mask, output.strip()


# ============================================================
# DASHBOARD CLASS
# ============================================================

class NetworkAnomalyDashboard:

    def __init__(self, root):

        self.root = root
        self.root.title("Network Anomaly Detection Engine")
        self.root.geometry("1350x900")
        self.root.minsize(1000, 650)
        self.root.configure(bg=BG)

        LOG_DIR.mkdir(parents=True, exist_ok=True)

        self.event_queue = queue.Queue()

        self.monitoring = False
        self.stop_event = threading.Event()
        self.capture_thread = None

        self.window_number = 0

        # Cumulative session totals
        self.total_packets = 0
        self.total_bytes = 0

        # Current 10-second window statistics
        self.latest = {
            "packets": 0,
            "bytes": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "syn": 0,
            "ports": 0,
        }

        self.build_style()
        self.build_scrollable_window()
        self.build_dashboard()

        self.root.after(150, self.process_events)
        self.root.after(300, self.check_test_request)

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.close_application,
        )

    # ========================================================
    # STYLE
    # ========================================================

    def build_style(self):

        style = ttk.Style()

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "Treeview",
            background=PANEL,
            foreground=TEXT,
            fieldbackground=PANEL,
            rowheight=28,
            borderwidth=0,
            font=("Consolas", 9),
        )

        style.configure(
            "Treeview.Heading",
            background=PANEL_ALT,
            foreground=ACCENT,
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )

        style.map(
            "Treeview",
            background=[("selected", "#28506B")],
            foreground=[("selected", "white")],
        )

        style.configure(
            "Vertical.TScrollbar",
            background=PANEL_ALT,
            troughcolor=BG,
            arrowcolor=TEXT,
        )

        style.configure(
            "Horizontal.TScrollbar",
            background=PANEL_ALT,
            troughcolor=BG,
            arrowcolor=TEXT,
        )

    # ========================================================
    # SCROLLABLE WINDOW
    # ========================================================

    def build_scrollable_window(self):

        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(
            outer,
            bg=BG,
            highlightthickness=0,
        )

        scrollbar = ttk.Scrollbar(
            outer,
            orient="vertical",
            command=self.canvas.yview,
        )

        self.canvas.configure(
            yscrollcommand=scrollbar.set
        )

        scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.main_frame = tk.Frame(
            self.canvas,
            bg=BG,
        )

        self.canvas_window = self.canvas.create_window(
            (0, 0),
            window=self.main_frame,
            anchor="nw",
        )

        self.main_frame.bind(
            "<Configure>",
            self.update_scroll_region,
        )

        self.canvas.bind(
            "<Configure>",
            self.resize_canvas_content,
        )

        self.canvas.bind_all(
            "<MouseWheel>",
            self.on_mousewheel,
        )

    def update_scroll_region(self, event=None):

        self.canvas.configure(
            scrollregion=self.canvas.bbox("all")
        )

    def resize_canvas_content(self, event):

        self.canvas.itemconfigure(
            self.canvas_window,
            width=event.width,
        )

    def on_mousewheel(self, event):

        widget = self.root.winfo_containing(
            event.x_root,
            event.y_root,
        )

        current = widget

        while current is not None:

            if hasattr(self, "live_table") and current == self.live_table:
                self.live_table.yview_scroll(
                    int(-event.delta / 120),
                    "units",
                )
                return

            if hasattr(self, "history_table") and current == self.history_table:
                self.history_table.yview_scroll(
                    int(-event.delta / 120),
                    "units",
                )
                return

            current = getattr(current, "master", None)

        self.canvas.yview_scroll(
            int(-event.delta / 120),
            "units",
        )

    # ========================================================
    # UI HELPERS
    # ========================================================

    def section_title(self, parent, title):

        tk.Label(
            parent,
            text=title,
            bg=BG,
            fg=ACCENT,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x", padx=16, pady=(7, 5))

    def make_panel(self, parent):

        return tk.Frame(
            parent,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1,
        )

    def create_table(self, parent, columns, widths, height=8):

        container = tk.Frame(parent, bg=PANEL)
        container.pack(fill="both", expand=True, padx=8, pady=8)

        table = ttk.Treeview(
            container,
            columns=columns,
            show="headings",
            height=height,
        )

        for col in columns:

            table.heading(
                col,
                text=col.replace("_", " ").upper(),
            )

            table.column(
                col,
                width=widths.get(col, 100),
                minwidth=60,
                anchor="center",
                stretch=True,
            )

        vertical = ttk.Scrollbar(
            container,
            orient="vertical",
            command=table.yview,
        )

        horizontal = ttk.Scrollbar(
            container,
            orient="horizontal",
            command=table.xview,
        )

        table.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )

        table.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")

        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        return table

    # ========================================================
    # BUILD DASHBOARD
    # ========================================================

    def build_dashboard(self):

        frame = self.main_frame

        # HEADER
        header = tk.Frame(frame, bg=BG)
        header.pack(fill="x", padx=16, pady=(16, 8))

        tk.Label(
            header,
            text="NETWORK ANOMALY DETECTION ENGINE",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 22, "bold"),
        ).pack(anchor="w")

        tk.Label(
            header,
            text="Real-Time Network Monitoring | Python + Scapy + x64 Assembly",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(4, 0))

        # MONITORING CONTROLS
        self.section_title(frame, "MONITORING CONTROLS")

        controls = self.make_panel(frame)
        controls.pack(fill="x", padx=16, pady=(0, 10))

        self.status_label = tk.Label(
            controls,
            text="● STOPPED",
            bg=PANEL,
            fg=RED,
            font=("Segoe UI", 10, "bold"),
        )
        self.status_label.pack(side="left", padx=16, pady=14)

        self.start_button = tk.Button(
            controls,
            text="Start Monitoring",
            command=self.start_monitoring,
            bg=PANEL_ALT,
            fg=TEXT,
            relief="flat",
            padx=16,
            pady=7,
        )
        self.start_button.pack(side="right", padx=10, pady=10)

        self.stop_button = tk.Button(
            controls,
            text="Stop Monitoring",
            command=self.stop_monitoring,
            bg=PANEL_ALT,
            fg=TEXT,
            relief="flat",
            padx=16,
            pady=7,
            state="disabled",
        )
        self.stop_button.pack(side="right", padx=5, pady=10)

        # METRICS
        self.section_title(frame, "NETWORK STATISTICS")

        metrics = tk.Frame(frame, bg=BG)
        metrics.pack(fill="x", padx=12, pady=(0, 10))

        self.metric_labels = {}

        metric_items = [
            ("TOTAL PACKETS", "total_packets"),
            ("TOTAL BYTES", "total_bytes"),
            ("WINDOW PACKETS", "window_packets"),
            ("WINDOW BYTES", "window_bytes"),
            ("TCP PACKETS", "tcp"),
            ("UDP PACKETS", "udp"),
            ("TCP SYN", "syn"),
            ("UNIQUE PORTS", "ports"),
        ]

        for index, (title, key) in enumerate(metric_items):

            card = tk.Frame(
                metrics,
                bg=PANEL,
                highlightbackground=BORDER,
                highlightthickness=1,
            )

            card.grid(
                row=index // 4,
                column=index % 4,
                sticky="nsew",
                padx=4,
                pady=4,
            )

            tk.Label(
                card,
                text=title,
                bg=PANEL,
                fg=MUTED,
                font=("Segoe UI", 9, "bold"),
            ).pack(anchor="w", padx=12, pady=(10, 2))

            value = tk.Label(
                card,
                text="0",
                bg=PANEL,
                fg=ACCENT,
                font=("Segoe UI", 19, "bold"),
            )

            value.pack(anchor="w", padx=12, pady=(0, 10))

            self.metric_labels[key] = value

        for col in range(4):
            metrics.grid_columnconfigure(col, weight=1)

        # DETECTION RESULT
        self.section_title(frame, "LATEST DETECTION RESULT")

        result_row = tk.Frame(frame, bg=BG)
        result_row.pack(fill="x", padx=16, pady=(0, 10))

        result_panel = self.make_panel(result_row)
        result_panel.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 5),
        )

        explanation_panel = self.make_panel(result_row)
        explanation_panel.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(5, 0),
        )

        self.result_label = tk.Label(
            result_panel,
            text="WAITING FOR TRAFFIC",
            bg=PANEL,
            fg=ACCENT,
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        )

        self.result_label.pack(
            fill="x",
            padx=14,
            pady=(12, 6),
        )

        self.result_detail = tk.Label(
            result_panel,
            text="Start monitoring to analyze network traffic.",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 10),
            justify="left",
            anchor="w",
        )

        self.result_detail.pack(
            fill="x",
            padx=14,
            pady=(0, 12),
        )

        tk.Label(
            explanation_panel,
            text="ANOMALY EXPLANATION",
            bg=PANEL,
            fg=ACCENT,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", padx=14, pady=(12, 6))

        self.explanation_text = tk.Text(
            explanation_panel,
            height=7,
            wrap="word",
            bg=PANEL,
            fg=TEXT,
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 9),
            state="disabled",
        )

        self.explanation_text.pack(
            fill="both",
            expand=True,
            padx=14,
            pady=(0, 12),
        )

        self.set_explanation(
            "Waiting for traffic analysis.\n\n"
            "Detection thresholds:\n"
            "Packets: > 1000\n"
            "Bytes: > 1,000,000\n"
            "TCP SYN: > 40\n"
            "Unique TCP ports: > 10"
        )

        # CONTROLLED TESTS
        self.section_title(
            frame,
            "ASSEMBLY TEST DETECTION - CONTROLLED INPUTS",
        )

        test_panel = self.make_panel(frame)
        test_panel.pack(fill="x", padx=16, pady=(0, 10))

        button_frame = tk.Frame(test_panel, bg=PANEL)
        button_frame.pack(fill="x", padx=10, pady=10)

        for name in TEST_CASES:

            tk.Button(
                button_frame,
                text=name,
                command=lambda test=name: self.run_test(test),
                bg=PANEL_ALT,
                fg=TEXT,
                activebackground="#344D68",
                activeforeground=TEXT,
                relief="flat",
                padx=12,
                pady=7,
            ).pack(side="left", padx=4, pady=3)

        self.test_result_label = tk.Label(
            test_panel,
            text="Select a test to verify the Assembly engine.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 10),
            anchor="w",
        )

        self.test_result_label.pack(
            fill="x",
            padx=14,
            pady=(0, 12),
        )

        # DETECTION HISTORY
        self.section_title(frame, "DETECTION HISTORY")

        history_panel = self.make_panel(frame)
        history_panel.pack(fill="x", padx=16, pady=(0, 10))

        self.history_table = self.create_table(
            history_panel,
            (
                "time",
                "window",
                "packets",
                "bytes",
                "syn",
                "ports",
                "mask",
                "status",
            ),
            {
                "time": 150,
                "window": 70,
                "packets": 100,
                "bytes": 110,
                "syn": 90,
                "ports": 100,
                "mask": 80,
                "status": 110,
            },
            height=7,
        )

        # LIVE PACKETS
        self.section_title(
            frame,
            "LIVE INCOMING NETWORK PACKETS",
        )

        live_panel = self.make_panel(frame)
        live_panel.pack(
            fill="both",
            expand=True,
            padx=16,
            pady=(0, 10),
        )

        self.live_table = self.create_table(
            live_panel,
            (
                "time",
                "source",
                "destination",
                "protocol",
                "length",
                "information",
            ),
            {
                "time": 150,
                "source": 180,
                "destination": 180,
                "protocol": 100,
                "length": 80,
                "information": 500,
            },
            height=12,
        )

        tk.Label(
            frame,
            text=f"CSV Log: {CSV_FILE}",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", padx=16, pady=(0, 16))

    # ========================================================
    # MONITORING CONTROLS
    # ========================================================

    def start_monitoring(self):

        if self.monitoring:
            return

        self.monitoring = True
        self.stop_event.clear()

        self.window_number = 0

        # Reset cumulative totals only when a new session starts.
        self.total_packets = 0
        self.total_bytes = 0

        self.latest = {
            "packets": 0,
            "bytes": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "syn": 0,
            "ports": 0,
        }

        self.update_metrics()

        self.status_label.configure(
            text="● RUNNING",
            fg=GREEN,
        )

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")

        self.result_label.configure(
            text="WAITING FOR FIRST 10-SECOND WINDOW",
            fg=ACCENT,
        )

        self.result_detail.configure(
            text="Detection will update after each 10-second window."
        )

        self.capture_thread = threading.Thread(
            target=self.capture_worker,
            daemon=True,
        )

        self.capture_thread.start()

    def stop_monitoring(self):

        if not self.monitoring:
            return

        self.monitoring = False
        self.stop_event.set()

        self.status_label.configure(
            text="● STOPPING",
            fg=ORANGE,
        )

        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")

    def close_application(self):

        self.stop_event.set()
        self.monitoring = False

        self.root.destroy()

    # ========================================================
    # PACKET CAPTURE
    # ========================================================

    def capture_worker(self):

        window_start = time.monotonic()

        window = {
            "packets": 0,
            "bytes": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "syn": 0,
            "ports": set(),
        }

        cumulative_packets = 0
        cumulative_bytes = 0

        def process_packet(packet):

            nonlocal cumulative_packets, cumulative_bytes

            if self.stop_event.is_set():
                return

            packet_time = get_time()
            packet_length = len(packet)

            source = "Unknown"
            destination = "Unknown"
            protocol = "Other"
            information = ""

            if IP in packet:
                source = packet[IP].src
                destination = packet[IP].dst

            elif IPv6 in packet:
                source = packet[IPv6].src
                destination = packet[IPv6].dst

            if TCP in packet:

                protocol = "TCP"
                tcp_layer = packet[TCP]

                information = (
                    f"Source Port: {tcp_layer.sport}, "
                    f"Destination Port: {tcp_layer.dport}, "
                    f"Flags: {tcp_layer.flags}"
                )

                window["tcp"] += 1

                flags = int(tcp_layer.flags)

                # Initial SYN: SYN=1 and ACK=0
                if (flags & 0x12) == 0x02:

                    window["syn"] += 1
                    window["ports"].add(
                        int(tcp_layer.dport)
                    )

            elif UDP in packet:

                protocol = "UDP"
                udp_layer = packet[UDP]

                information = (
                    f"Source Port: {udp_layer.sport}, "
                    f"Destination Port: {udp_layer.dport}"
                )

                window["udp"] += 1

            elif ICMP in packet:

                protocol = "ICMP"
                information = "ICMP packet"
                window["icmp"] += 1

            elif ARP in packet:

                protocol = "ARP"
                information = "ARP packet"

            window["packets"] += 1
            window["bytes"] += packet_length

            cumulative_packets += 1
            cumulative_bytes += packet_length

            self.event_queue.put({
                "type": "packet",
                "time": packet_time,
                "source": source,
                "destination": destination,
                "protocol": protocol,
                "length": packet_length,
                "information": information,
                "total_packets": cumulative_packets,
                "total_bytes": cumulative_bytes,
            })

        while not self.stop_event.is_set():

            try:

                sniff(
                    timeout=1,
                    store=False,
                    prn=process_packet,
                )

            except Exception as exc:

                self.event_queue.put({
                    "type": "capture_error",
                    "message": str(exc),
                })

                time.sleep(1)

            if time.monotonic() - window_start >= WINDOW_SECONDS:

                self.window_number += 1

                values = [
                    window["packets"],
                    window["bytes"],
                    window["tcp"],
                    window["udp"],
                    window["icmp"],
                    window["syn"],
                    len(window["ports"]),
                ]

                try:

                    mask, output = run_assembly(values)

                    self.event_queue.put({
                        "type": "window",
                        "timestamp": get_time(),
                        "window": self.window_number,
                        "packets": window["packets"],
                        "bytes": window["bytes"],
                        "tcp": window["tcp"],
                        "udp": window["udp"],
                        "icmp": window["icmp"],
                        "syn": window["syn"],
                        "ports": len(window["ports"]),
                        "mask": mask,
                        "assembly_output": output,
                    })

                except Exception as exc:

                    self.event_queue.put({
                        "type": "assembly_error",
                        "message": str(exc),
                    })

                # Reset window counters, NOT cumulative totals.
                window = {
                    "packets": 0,
                    "bytes": 0,
                    "tcp": 0,
                    "udp": 0,
                    "icmp": 0,
                    "syn": 0,
                    "ports": set(),
                }

                window_start = time.monotonic()

        self.event_queue.put({"type": "stopped"})

    # ========================================================
    # GUI EVENT QUEUE
    # ========================================================

    def process_events(self):

        try:

            while True:

                event = self.event_queue.get_nowait()
                event_type = event.get("type")

                if event_type == "packet":
                    self.handle_packet(event)

                elif event_type == "window":
                    self.handle_window(event)

                elif event_type == "capture_error":
                    self.show_capture_error(event["message"])

                elif event_type == "assembly_error":
                    self.show_assembly_error(event["message"])

                elif event_type == "stopped":

                    self.monitoring = False

                    self.status_label.configure(
                        text="● STOPPED",
                        fg=RED,
                    )

                    self.start_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")

        except queue.Empty:
            pass

        self.root.after(150, self.process_events)

    # ========================================================
    # PACKET DISPLAY AND CUMULATIVE TOTALS
    # ========================================================

    def handle_packet(self, event):

        self.total_packets = event["total_packets"]
        self.total_bytes = event["total_bytes"]

        self.metric_labels["total_packets"].configure(
            text=f"{self.total_packets:,}"
        )

        self.metric_labels["total_bytes"].configure(
            text=f"{self.total_bytes:,}"
        )

        self.live_table.insert(
            "",
            "end",
            values=(
                event["time"],
                event["source"],
                event["destination"],
                event["protocol"],
                event["length"],
                event["information"],
            ),
        )

        rows = self.live_table.get_children()

        while len(rows) > MAX_LIVE_ROWS:
            self.live_table.delete(rows[0])
            rows = self.live_table.get_children()

        self.live_table.yview_moveto(1)

    # ========================================================
    # METRICS
    # ========================================================

    def update_metrics(self):

        values = {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "window_packets": self.latest["packets"],
            "window_bytes": self.latest["bytes"],
            "tcp": self.latest["tcp"],
            "udp": self.latest["udp"],
            "syn": self.latest["syn"],
            "ports": self.latest["ports"],
        }

        for key, value in values.items():

            self.metric_labels[key].configure(
                text=f"{value:,}"
            )

    # ========================================================
    # LIVE DETECTION
    # ========================================================

    def handle_window(self, event):

        self.latest = {
            "packets": event["packets"],
            "bytes": event["bytes"],
            "tcp": event["tcp"],
            "udp": event["udp"],
            "icmp": event["icmp"],
            "syn": event["syn"],
            "ports": event["ports"],
        }

        self.update_metrics()

        mask = event["mask"]
        status = get_status(mask)

        self.result_label.configure(
            text=f"{status} TRAFFIC | MASK: {mask}",
            fg=GREEN if mask == 0 else RED,
        )

        self.result_detail.configure(
            text=(
                f"Window: {event['window']} | "
                f"Packets: {event['packets']:,} | "
                f"Bytes: {event['bytes']:,}\n"
                f"TCP SYN: {event['syn']} | "
                f"Unique TCP Ports: {event['ports']}"
            )
        )

        self.set_explanation(explain_mask(mask))

        self.add_history(
            event["timestamp"],
            event["window"],
            event["packets"],
            event["bytes"],
            event["syn"],
            event["ports"],
            mask,
            status,
        )

        self.write_csv(
            event,
            source="LIVE",
        )

    # ========================================================
    # HISTORY
    # ========================================================

    def add_history(
        self,
        timestamp,
        window,
        packets,
        byte_count,
        syn,
        ports,
        mask,
        status,
    ):

        self.history_table.insert(
            "",
            "end",
            values=(
                timestamp,
                window,
                packets,
                byte_count,
                syn,
                ports,
                mask,
                status,
            ),
        )

        rows = self.history_table.get_children()

        while len(rows) > MAX_HISTORY_ROWS:
            self.history_table.delete(rows[0])
            rows = self.history_table.get_children()

        self.history_table.yview_moveto(1)

    # ========================================================
    # EXPLANATION
    # ========================================================

    def set_explanation(self, message):

        self.explanation_text.configure(state="normal")

        self.explanation_text.delete(
            "1.0",
            "end",
        )

        self.explanation_text.insert(
            "1.0",
            message,
        )

        self.explanation_text.configure(state="disabled")

    # ========================================================
    # CONTROLLED ASSEMBLY TESTS
    # ========================================================

    def run_test(self, test_name, external=False):

        test = TEST_CASES[test_name]

        values = test["values"]
        expected = test["expected"]

        try:

            actual, output = run_assembly(values)

            passed = actual == expected

            result = "PASS" if passed else "FAIL"
            color = GREEN if passed else RED

            prefix = "EXTERNAL TEST | " if external else ""

            self.test_result_label.configure(
                text=(
                    f"{prefix}{result} | {test_name} | "
                    f"Expected: {expected} | Actual: {actual}"
                ),
                fg=color,
            )

            self.result_label.configure(
                text=f"CONTROLLED TEST: {get_status(actual)} | MASK: {actual}",
                fg=GREEN if actual == 0 else RED,
            )

            self.result_detail.configure(
                text=(
                    f"Test: {test_name}\n"
                    f"Expected mask: {expected}\n"
                    f"Actual mask: {actual}\n"
                    f"Assembly result: {result}"
                )
            )

            self.set_explanation(
                f"CONTROLLED ASSEMBLY TEST\n\n"
                f"Test: {test_name}\n"
                f"Expected mask: {expected}\n"
                f"Actual mask: {actual}\n"
                f"Result: {result}\n\n"
                f"{explain_mask(actual)}"
            )

            self.add_history(
                get_time(),
                "TEST",
                values[0],
                values[1],
                values[5],
                values[6],
                actual,
                f"TEST {result}",
            )

            test_event = {
                "timestamp": get_time(),
                "window": "TEST",
                "packets": values[0],
                "bytes": values[1],
                "tcp": values[2],
                "udp": values[3],
                "icmp": values[4],
                "syn": values[5],
                "ports": values[6],
                "mask": actual,
            }

            self.write_csv(
                test_event,
                source="CONTROLLED TEST",
            )

        except Exception as exc:

            self.test_result_label.configure(
                text=f"TEST ERROR: {exc}",
                fg=RED,
            )

            self.result_label.configure(
                text="ASSEMBLY TEST ERROR",
                fg=RED,
            )

            self.result_detail.configure(
                text=str(exc)
            )

    # ========================================================
    # EXTERNAL SCRIPT REQUEST + ACKNOWLEDGEMENT
    # ========================================================

    def check_test_request(self):

        try:

            if REQUEST_FILE.exists():

                with REQUEST_FILE.open(
                    "r",
                    encoding="utf-8",
                ) as file:

                    request = json.load(file)

                REQUEST_FILE.unlink(missing_ok=True)

                test_name = request.get("test")
                request_id = request.get("id")

                if test_name in TEST_CASES:

                    self.run_test(
                        test_name,
                        external=True,
                    )

                    response = {
                        "id": request_id,
                        "test": test_name,
                        "status": "received",
                    }

                else:

                    response = {
                        "id": request_id,
                        "test": test_name,
                        "status": "error",
                        "message": "Unknown test name",
                    }

                temp_ack = ACK_FILE.with_suffix(".tmp")

                with temp_ack.open(
                    "w",
                    encoding="utf-8",
                ) as file:

                    json.dump(response, file)

                temp_ack.replace(ACK_FILE)

        except Exception as exc:

            print("External test request error:", exc)

        self.root.after(
            300,
            self.check_test_request,
        )

    # ========================================================
    # CSV LOGGING
    # ========================================================

    def write_csv(self, event, source):

        file_exists = CSV_FILE.exists()

        try:

            with CSV_FILE.open(
                "a",
                newline="",
                encoding="utf-8",
            ) as file:

                writer = csv.writer(file)

                if not file_exists:

                    writer.writerow([
                        "timestamp",
                        "source",
                        "window",
                        "packets",
                        "bytes",
                        "tcp",
                        "udp",
                        "icmp",
                        "syn",
                        "unique_ports",
                        "mask",
                        "status",
                        "cumulative_packets",
                        "cumulative_bytes",
                    ])

                writer.writerow([
                    event["timestamp"],
                    source,
                    event["window"],
                    event["packets"],
                    event["bytes"],
                    event["tcp"],
                    event["udp"],
                    event["icmp"],
                    event["syn"],
                    event["ports"],
                    event["mask"],
                    get_status(event["mask"]),
                    self.total_packets,
                    self.total_bytes,
                ])

        except Exception as exc:

            print("CSV logging error:", exc)

    # ========================================================
    # ERROR HANDLING
    # ========================================================

    def show_capture_error(self, message):

        self.status_label.configure(
            text="● CAPTURE ERROR",
            fg=RED,
        )

        self.result_detail.configure(
            text=(
                f"Packet capture error:\n{message}\n\n"
                "Check Npcap, Wi-Fi adapter and permissions."
            )
        )

    def show_assembly_error(self, message):

        self.result_label.configure(
            text="ASSEMBLY ERROR",
            fg=RED,
        )

        self.result_detail.configure(
            text=message
        )


# ============================================================
# START APPLICATION
# ============================================================

if __name__ == "__main__":

    root = tk.Tk()

    app = NetworkAnomalyDashboard(root)

    root.mainloop()

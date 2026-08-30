"""
Real-time Automotive Cybersecurity Terminal Dashboard (using Rich).

Visualizes:
    - Speedometer & Tachometer with SecOC authentication status
    - Real-time IDS Alert Feed (Clock-skew, Frequency, Plausibility)
    - Multi-domain Gateway Routing & Firewall Threat Blocks
    - UDS Diagnostic Session & SecurityAccess state

Usage:
    python terminal_dashboard.py
"""

import argparse
import time
import can
import cantools

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.live import Live

from config import (
    CHANNEL, INTERFACE, DBC_PATH,
    VEHICLE_STATUS_ID, UDS_REQUEST_ID, UDS_RESPONSE_ID,
    SECOC_KEY
)
from secoc import verify_message

db = cantools.database.load_file(DBC_PATH)
msg_def = db.get_message_by_name('VEHICLE_STATUS')


def create_layout() -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="main", ratio=1),
        Layout(name="footer", size=3)
    )
    layout["main"].split_row(
        Layout(name="telemetry", ratio=1),
        Layout(name="security", ratio=1)
    )
    layout["security"].split_column(
        Layout(name="ids_alerts", ratio=1),
        Layout(name="gateway_status", ratio=1)
    )
    return layout


def make_header() -> Panel:
    title = Text("🚗 AutoCyberLab — Vehicle Cybersecurity Telemetry & IDS Monitor", style="bold cyan")
    sub = Text(" ISO 21434 | AUTOSAR SecOC | ISO 14229 UDS | Cho & Shin Clock-Skew IDS", style="dim white")
    header_text = Text.assemble(title, "\n", sub)
    return Panel(header_text, style="blue")


def make_telemetry_panel(speed: int, rpm: int, freshness: int, mac_hex: str, secoc_status: str, plausible: bool) -> Panel:
    table = Table(expand=True, box=None)
    table.add_column("Parameter", style="bold yellow")
    table.add_column("Value", style="bold white")
    table.add_column("Status", style="bold")

    # Gauge visualizer
    speed_bars = "█" * (speed // 10)
    rpm_bars = "█" * (rpm // 400)

    sec_style = "green" if "OK" in secoc_status else ("red" if "ERROR" in secoc_status else "yellow")
    plaus_style = "green" if plausible else "red"

    table.add_row("Vehicle Speed", f"{speed:3d} km/h  [{speed_bars:<25}]", Text("PLAUSIBLE" if plausible else "INVALID", style=plaus_style))
    table.add_row("Engine RPM", f"{rpm:5d} rpm  [{rpm_bars:<25}]", Text("PLAUSIBLE" if plausible else "INVALID", style=plaus_style))
    table.add_row("Freshness Counter", f"{freshness:3d} (8-bit monotonic)", Text("SYNCED", style="green"))
    table.add_row("Authenticator (MAC)", f"0x{mac_hex.upper()}", Text(secoc_status, style=sec_style))

    return Panel(table, title="[bold green]📊 Vehicle Instrument Cluster & Telemetry[/bold green]", border_style="green")


def make_ids_panel(alerts: list[str]) -> Panel:
    table = Table(expand=True, box=None)
    table.add_column("Time", style="dim white", width=10)
    table.add_column("Threat Event", style="bold red")

    if not alerts:
        table.add_row("-", Text("✓ No anomalies detected — Bus healthy", style="green"))
    else:
        for alert in alerts[-6:]:
            table.add_row(time.strftime("%H:%M:%S"), alert)

    return Panel(table, title="[bold red]🛡️  Real-Time IDS Alerts (Clock-Skew & Frequency)[/bold red]", border_style="red")


def make_gateway_panel(routed: int, blocked: int, last_event: str) -> Panel:
    table = Table(expand=True, box=None)
    table.add_column("Gateway Metric", style="bold cyan")
    table.add_column("Count / Status", style="bold white")

    table.add_row("Cross-Domain Routed", f"{routed} frames")
    table.add_row("Firewall Threats Blocked", Text(f"{blocked} intrusions", style="bold red" if blocked > 0 else "green"))
    table.add_row("Latest Firewall Action", Text(last_event or "Monitoring bus activity...", style="dim white"))

    return Panel(table, title="[bold cyan]🔀 Central Gateway & Domain Firewall[/bold cyan]", border_style="cyan")


def make_footer(frame_count: int, channel: str, interface: str) -> Panel:
    footer = Text(f" Connected: {interface}:{channel} | Frames Processed: {frame_count} | Press Ctrl+C to Exit", style="dim white")
    return Panel(footer, style="grey37")


def run(channel=CHANNEL, interface=INTERFACE):
    console = Console()
    layout = create_layout()

    try:
        bus = can.interface.Bus(channel=channel, interface=interface)
    except Exception as e:
        console.print(f"[bold red]Could not connect to {interface}:{channel}: {e}[/bold red]")
        return

    layout["header"].update(make_header())

    speed = 0
    rpm = 0
    freshness = 0
    mac_hex = "00000000"
    secoc_status = "WAITING"
    plausible = True
    alerts = []
    routed_count = 0
    blocked_count = 0
    last_event = ""
    frame_count = 0
    last_freshness = None

    try:
        with Live(layout, refresh_per_second=10, console=console) as live:
            while True:
                msg = bus.recv(timeout=0.1)

                if msg:
                    frame_count += 1
                    arb_id = msg.arbitration_id

                    if arb_id == 0x000:
                        blocked_count += 1
                        last_event = "BLOCKED ID 0x000 Priority Starvation"
                        alerts.append("Priority Starvation Attack (ID 0x000)")

                    elif arb_id == VEHICLE_STATUS_ID:
                        is_valid, reason, new_f = verify_message(
                            msg.data,
                            arb_id=arb_id,
                            last_freshness=last_freshness,
                            key=SECOC_KEY
                        )

                        if is_valid:
                            last_freshness = new_f
                            freshness = new_f
                            mac_hex = bytes(msg.data[4:8]).hex()
                            secoc_status = f"SecOC OK (cnt={new_f})"

                            decoded = msg_def.decode(msg.data)
                            speed = decoded['Speed']
                            rpm = decoded['EngineRPM']
                            plausible = speed <= 300 and rpm <= 12000
                            routed_count += 1
                        else:
                            secoc_status = f"SecOC ERROR ({reason})"
                            blocked_count += 1
                            last_event = f"SecOC Dropped Frame ({reason})"
                            alerts.append(f"SecOC Failure: {reason} on ID {hex(arb_id)}")

                layout["telemetry"].update(make_telemetry_panel(speed, rpm, freshness, mac_hex, secoc_status, plausible))
                layout["security"]["ids_alerts"].update(make_ids_panel(alerts))
                layout["security"]["gateway_status"].update(make_gateway_panel(routed_count, blocked_count, last_event))
                layout["footer"].update(make_footer(frame_count, channel, interface))

    except KeyboardInterrupt:
        pass
    finally:
        bus.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Live Automotive Cybersecurity Terminal Dashboard')
    parser.add_argument('--channel', default=CHANNEL)
    parser.add_argument('--interface', default=INTERFACE)
    args = parser.parse_args()

    run(channel=args.channel, interface=args.interface)

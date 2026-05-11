import customtkinter as ctk

from tkinter import END
from threading import Thread
from scapy.all import get_if_list

from packet_sniffer import (
    start_sniffer,
    save_pcap
)

from arp_detector import start_arp_detector
from network_scanner import scan_network


# =====================================
# THEME SETTINGS
# =====================================
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


# =====================================
# MAIN GUI CLASS
# =====================================
class PacketSnifferGUI(ctk.CTk):

    def __init__(self):

        super().__init__()

        # Window Settings
        self.title(
            "Advanced Packet Sniffer + ARP Detector"
        )

        self.geometry("1300x750")

        # Counters
        self.packet_count = 0
        self.alert_count = 0

        # =====================================
        # TITLE
        # =====================================
        self.title_label = ctk.CTkLabel(

            self,

            text=(
                "Advanced Packet Sniffer + "
                "ARP Detector"
            ),

            font=("Arial", 30, "bold")
        )

        self.title_label.pack(pady=20)

        # =====================================
        # TOP FRAME
        # =====================================
        self.top_frame = ctk.CTkFrame(self)

        self.top_frame.pack(
            fill="x",
            padx=20,
            pady=10
        )

        # =====================================
        # INTERFACE DROPDOWN
        # =====================================
        self.interface_label = ctk.CTkLabel(
            self.top_frame,
            text="Select Interface:"
        )

        self.interface_label.pack(
            side="left",
            padx=10
        )

        self.interfaces = get_if_list()

        self.interface_menu = ctk.CTkComboBox(
            self.top_frame,
            values=self.interfaces,
            width=250
        )

        self.interface_menu.pack(
            side="left",
            padx=10
        )

        if len(self.interfaces) > 0:
            self.interface_menu.set(
                self.interfaces[0]
            )

        # =====================================
        # FILTER MENU
        # =====================================
        self.filter_menu = ctk.CTkComboBox(
            self.top_frame,
            values=[
                "ALL",
                "TCP",
                "UDP",
                "DNS",
                "ARP",
                "ICMP"
            ],
            width=120
        )

        self.filter_menu.pack(
            side="left",
            padx=10
        )

        self.filter_menu.set("ALL")

        # =====================================
        # START BUTTON
        # =====================================
        self.start_button = ctk.CTkButton(

            self.top_frame,

            text="Start Monitoring",

            command=self.start_monitoring
        )

        self.start_button.pack(
            side="left",
            padx=10
        )

        # =====================================
        # SAVE PCAP BUTTON
        # =====================================
        self.save_button = ctk.CTkButton(

            self.top_frame,

            text="Save PCAP",

            command=self.save_capture
        )

        self.save_button.pack(
            side="left",
            padx=10
        )

        # =====================================
        # SCAN DEVICES BUTTON
        # =====================================
        self.scan_button = ctk.CTkButton(

            self.top_frame,

            text="Scan Devices",

            command=self.scan_devices
        )

        self.scan_button.pack(
            side="left",
            padx=10
        )

        # =====================================
        # CLEAR LOGS BUTTON
        # =====================================
        self.clear_button = ctk.CTkButton(

            self.top_frame,

            text="Clear Logs",

            command=self.clear_logs
        )

        self.clear_button.pack(
            side="left",
            padx=10
        )

        # =====================================
        # STATS FRAME
        # =====================================
        self.stats_frame = ctk.CTkFrame(self)

        self.stats_frame.pack(
            fill="x",
            padx=20,
            pady=10
        )

        # Packet Counter
        self.packet_label = ctk.CTkLabel(

            self.stats_frame,

            text="Packets Captured: 0",

            font=("Arial", 18)
        )

        self.packet_label.pack(
            side="left",
            padx=20
        )

        # Alert Counter
        self.alert_label = ctk.CTkLabel(

            self.stats_frame,

            text="ARP Alerts: 0",

            font=("Arial", 18)
        )

        self.alert_label.pack(
            side="left",
            padx=20
        )

        # =====================================
        # SEARCH BAR
        # =====================================
        self.search_entry = ctk.CTkEntry(

            self,

            placeholder_text=(
                "Search IP / Port / Protocol"
            ),

            width=500
        )

        self.search_entry.pack(
            pady=10
        )

        # =====================================
        # LOGS BOX
        # =====================================
        self.logs_box = ctk.CTkTextbox(

            self,

            width=1200,

            height=500,

            font=("Consolas", 14)
        )

        self.logs_box.pack(
            padx=20,
            pady=20
        )

    # =====================================
    # UPDATE LOGS
    # =====================================
    def update_logs(self, message):

        search_text = (
            self.search_entry.get().lower()
        )

        if search_text:

            if search_text not in message.lower():
                return

        self.logs_box.insert(
            END,
            message + "\n"
        )

        self.logs_box.see(END)

        # Packet Counter
        if "Packet Captured" in message:

            self.packet_count += 1

            self.packet_label.configure(
                text=(
                    f"Packets Captured: "
                    f"{self.packet_count}"
                )
            )

        # Alert Counter
        if "ARP SPOOFING DETECTED" in message:

            self.alert_count += 1

            self.alert_label.configure(
                text=(
                    f"ARP Alerts: "
                    f"{self.alert_count}"
                )
            )

    # =====================================
    # START MONITORING
    # =====================================
    def start_monitoring(self):

        interface = self.interface_menu.get()

        selected_filter = (
            self.filter_menu.get()
        )

        self.update_logs(

            f"\n[*] Monitoring Started "
            f"on {interface}\n"
        )

        # Sniffer Thread
        sniffer_thread = Thread(

            target=start_sniffer,

            args=(
                interface,
                self.update_logs,
                selected_filter
            ),

            daemon=True
        )

        # ARP Detector Thread
        arp_thread = Thread(

            target=start_arp_detector,

            args=(
                interface,
                self.update_logs
            ),

            daemon=True
        )

        sniffer_thread.start()
        arp_thread.start()

    # =====================================
    # CLEAR LOGS
    # =====================================
    def clear_logs(self):

        self.logs_box.delete(
            "1.0",
            END
        )

    # =====================================
    # SAVE PCAP
    # =====================================
    def save_capture(self):

        save_pcap()

        self.update_logs(
            "\n[+] PCAP Saved Successfully\n"
        )

    # =====================================
    # SCAN DEVICES
    # =====================================
    def scan_devices(self):

        self.update_logs(
            "\n[*] Scanning Network...\n"
        )

        devices = scan_network()

        for device in devices:

            self.update_logs(

                f"IP: {device['ip']} | "
                f"MAC: {device['mac']}"
            )


# =====================================
# MAIN
# =====================================
if __name__ == "__main__":

    app = PacketSnifferGUI()

    app.mainloop()
from scapy.all import *
import datetime

arp_table = {}


def log_alert(message):

    with open("alerts.txt", "a") as file:
        file.write(message + "\n")


def detect_arp_spoof(packet, alert_callback=None):

    if packet.haslayer(ARP):

        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc

        arp_info = f"\n[ARP Packet]\nIP Address : {ip}\nMAC Address: {mac}\n"

        print(arp_info)

        if alert_callback:
            alert_callback(arp_info)

        # Check for spoofing
        if ip in arp_table:

            if arp_table[ip] != mac:

                warning = f"""
[!!!] ARP SPOOFING DETECTED
Time          : {datetime.datetime.now()}
Victim IP     : {ip}
Original MAC  : {arp_table[ip]}
Fake MAC      : {mac}
"""

                print(warning)

                log_alert(warning)

                if alert_callback:
                    alert_callback(warning)

        else:
            arp_table[ip] = mac


def start_arp_detector(interface, alert_callback=None):

    sniff(
        iface=interface,
        filter="arp",
        prn=lambda packet: detect_arp_spoof(packet, alert_callback),
        store=False
    )
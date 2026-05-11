from scapy.all import *
from collections import defaultdict
import datetime


# =========================
# GLOBAL VARIABLES
# =========================
packet_stats = defaultdict(int)

captured_packets = []


# =========================
# ANALYZE PACKETS
# =========================
def analyze_packet(packet, packet_callback=None, selected_filter="ALL"):

    global captured_packets

    # =====================================
    # FILTERING
    # =====================================
    if selected_filter != "ALL":

        if selected_filter == "TCP" and not packet.haslayer(TCP):
            return

        if selected_filter == "UDP" and not packet.haslayer(UDP):
            return

        if selected_filter == "DNS" and not packet.haslayer(DNS):
            return

        if selected_filter == "ARP" and not packet.haslayer(ARP):
            return

        if selected_filter == "ICMP" and not packet.haslayer(ICMP):
            return

    # =====================================
    # PACKET OUTPUT
    # =====================================
    packet_info = "\n========== Packet Captured ==========\n"

    packet_info += f"Time: {datetime.datetime.now()}\n"

    # =====================================
    # ETHERNET LAYER
    # =====================================
    if packet.haslayer(Ether):

        packet_info += "\n[Ethernet]\n"

        packet_info += (
            f"Source MAC      : {packet[Ether].src}\n"
        )

        packet_info += (
            f"Destination MAC : {packet[Ether].dst}\n"
        )

    # =====================================
    # IP LAYER
    # =====================================
    if packet.haslayer(IP):

        packet_info += "\n[IP]\n"

        packet_info += (
            f"Source IP       : {packet[IP].src}\n"
        )

        packet_info += (
            f"Destination IP  : {packet[IP].dst}\n"
        )

        packet_info += (
            f"Protocol        : {packet[IP].proto}\n"
        )

        packet_stats["IP"] += 1

    # =====================================
    # TCP
    # =====================================
    if packet.haslayer(TCP):

        packet_stats["TCP"] += 1

        packet_info += "\n[TCP]\n"

        packet_info += (
            f"Source Port     : {packet[TCP].sport}\n"
        )

        packet_info += (
            f"Destination Port: {packet[TCP].dport}\n"
        )

        packet_info += (
            f"Flags           : {packet[TCP].flags}\n"
        )

    # =====================================
    # UDP
    # =====================================
    elif packet.haslayer(UDP):

        packet_stats["UDP"] += 1

        packet_info += "\n[UDP]\n"

        packet_info += (
            f"Source Port     : {packet[UDP].sport}\n"
        )

        packet_info += (
            f"Destination Port: {packet[UDP].dport}\n"
        )

    # =====================================
    # ICMP
    # =====================================
    elif packet.haslayer(ICMP):

        packet_stats["ICMP"] += 1

        packet_info += "\n[ICMP]\n"

        packet_info += (
            f"Type            : {packet[ICMP].type}\n"
        )

        packet_info += (
            f"Code            : {packet[ICMP].code}\n"
        )

    # =====================================
    # DNS
    # =====================================
    if packet.haslayer(DNS):

        packet_stats["DNS"] += 1

        packet_info += "\n[DNS Traffic Detected]\n"

        if packet.haslayer(DNSQR):

            try:
                dns_query = (
                    packet[DNSQR].qname.decode()
                )

                packet_info += (
                    f"DNS Query       : {dns_query}\n"
                )

            except:
                pass

    # =====================================
    # ARP
    # =====================================
    if packet.haslayer(ARP):

        packet_stats["ARP"] += 1

        packet_info += "\n[ARP]\n"

        packet_info += (
            f"Sender IP       : {packet[ARP].psrc}\n"
        )

        packet_info += (
            f"Sender MAC      : {packet[ARP].hwsrc}\n"
        )

        packet_info += (
            f"Target IP       : {packet[ARP].pdst}\n"
        )

    # =====================================
    # RAW PAYLOAD
    # =====================================
    if packet.haslayer(Raw):

        try:

            payload = (
                packet[Raw].load[:50]
            )

            packet_info += (
                f"\nPayload Preview : {payload}\n"
            )

        except:
            pass

    # =====================================
    # END OUTPUT
    # =====================================
    packet_info += "=====================================\n"

    # Save packet
    captured_packets.append(packet)

    # Print terminal
    print(packet_info)

    # Send to GUI
    if packet_callback:
        packet_callback(packet_info)


# =========================
# START SNIFFER
# =========================
def start_sniffer(

    interface,

    packet_callback=None,

    selected_filter="ALL"

):

    sniff(

        iface=interface,

        prn=lambda packet: analyze_packet(
            packet,
            packet_callback,
            selected_filter
        ),

        store=False
    )


# =========================
# SAVE PCAP FILE
# =========================
def save_pcap(

    filename="captures/network_capture.pcap"

):

    global captured_packets

    if captured_packets:

        wrpcap(filename, captured_packets)

        print(
            f"[+] PCAP Saved: {filename}"
        )


# =========================
# GET STATISTICS
# =========================
def get_packet_stats():

    return dict(packet_stats)
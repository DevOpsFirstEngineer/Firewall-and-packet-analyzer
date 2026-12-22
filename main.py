
import scapy.all as scapy
from scapy.all import Ether, IP, TCP, UDP, ICMP
from scapy.error import log_scapy
import logging
from pathlib import Path

count = 0

BASE_DIR = Path(__file__).resolve().parent

ZIP_DIR = BASE_DIR / "zips"
OUTPUT_DIR = BASE_DIR / "output"

ZIP_DIR.mkdir(parents=True, exist_ok=True)
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

log_scapy.setLevel(logging.INFO)
packet = scapy.Ether() / scapy.IP() / scapy.ICMP()
scapy.show_interfaces()
input_face = input(": ")


def techinal_info(packet):
 print(f"Version: {scapy.conf.version}")
 scapy.hexdump(packet)
 print("-------------------")
 print("-------------------")
 scapy.ls(packet)
 print("-------------------")
 print("-------------------")
 
def packet_callback(packet):
 global count
 count += 1
 print(f"Packet captured: {count}")
 packet.show()
sniff_pack = scapy.sniff(count=10,prn=packet_callback, iface=input_face, promisc=False)
for packet in sniff_pack:
  if scapy.Ether in packet:
   print("-------------------------------------------------------")
   
   print(f"Ether Address: {packet[Ether].src}")
   print("-------------------------------------------------------")


  if scapy.IP in packet:
   print("-------------------------------------------------------")
   
   print(f"IP Address: {packet[IP].src}")
   print("-------------------------------------------------------")
    

  if scapy.TCP in packet:
   print("-------------------------------------------------------")
   
   print(f"TCP packets: {packet[TCP].sport}, {packet[TCP].dport}")
   print("-------------------------------------------------------")

  if scapy.UDP in packet:
    print("-------------------------------------------------------")
    
    print(f"UDP port number: {packet[UDP].sport}")
    print("-------------------------------------------------------")

  if scapy.ICMP in packet:
   print("-------------------------------------------------------")
   
   print(f"TCMP packets: {packet[ICMP].sport}")
   print("-------------------------------------------------------")


sniff_pack.show()

def packet_editor(packet):
 cus_sniff = scapy.sniff(count=10, prn=packet_callback, iface="en0", promisc=False)
 print(f"{cus_sniff.summary()}\n")
 index = {"1" : "ip",  "2" : "Ether", "3" : "Tcp","4" : "Udp", "5" : "Icmp"}
 name_index = input(f": {index}")
 if name_index in index:
  selcted = index.get(name_index) 
 if selcted == "ip":  
  ip_name = input("packet[ip]: ")
 elif selcted == "Ether":
  Ether_name = input("packet[Ether]: ")
 elif selcted == "Tcp":
  TCP_name = input("packet[TCP]: ")
 elif selcted == "Udp":
  UDP_name = input("packet[UDP]: ")
 elif selcted == "Icmp":
  ICMP_name = input("packet[ICMP]: ")
 if scapy.IP in packet:
   try:
    packet[IP].src = ip_name
    packet[IP].dst = ip_name
    packet[IP].type = ip_name
    packet[IP].version = ip_name
    packet[IP].ihl = ip_name
    packet[IP].len = ip_name
    packet[IP].id = ip_name
    packet[IP].flags = ip_name
    packet[IP].ttl = ip_name
    packet[IP].proto = ip_name
    packet[IP].chksum = ip_name
   except(IndexError, ValueError, TypeError):
    pass
    if scapy.Ether in packet:
     packet[Ether].src = Ether_name
     packet[Ether].dst = Ether_name
     packet[Ether].type = Ether_name
   try:
    if scapy.TCP in packet:
     packet[TCP].sport = TCP_name
     packet[TCP].dport = TCP_name
     packet[TCP].seq = TCP_name
     packet[TCP].ack = TCP_name
     packet[TCP].flag = TCP_name
   except(IndexError, ValueError, TypeError):
    pass
    if scapy.UDP in packet:
     packet[UDP].sport = UDP_name
     packet[UDP].dport = UDP_name
     packet[UDP].len = UDP_name
     packet[UDP].chksum = UDP_name
   try: 
    if scapy.ICMP in packet:
     packet[ICMP].type = ICMP_name
     packet[ICMP].code = ICMP_name
     packet[ICMP].id = ICMP_name
     packet[ICMP].seq = ICMP_name
   except:
    print("Err")

ip = {}
ip_count = []
ipnum_count = 0

tcp = {}
tcp_count = []
tcpnum_count = 0

udp = {}
udp_count = []
udpnum_count = 0

icmp = {}
icmp_count = []
icmpnum_count = 0

def record():
 global ipnum_count
 for packet in sniff_pack:
  if scapy.IP in packet:
   ip[packet[IP].src] = ip.get(packet[IP].src, 0) + 1
   name = packet[IP].src
   ip_count.append(name)
   ipnum_count += 1

 global tcpnum_count
 for packet in sniff_pack:
  if scapy.TCP in packet:
   tcp[packet[TCP].sport] = tcp.get(packet[TCP].sport, 0) + 1
   name = packet[TCP].sport
   ip_count.append(name)
   tcp[packet[TCP].dport] = tcp.get(packet[TCP].dport, 0) + 1
   iv_name = packet[TCP].dport
   ip_count.append(iv_name)
   tcpnum_count += 1


 global udpnum_count
 for packet in sniff_pack:
  if scapy.UDP in packet:
   udp[packet[UDP].sport] = udp.get(packet[UDP].sport, 0) + 1
   name = packet[UDP].sport
   udp_count.append(name)
   udpnum_count += 1


 global icmpnum_count
 for packet in sniff_pack:
  if scapy.ICMP in packet:
   icmp[packet[ICMP].sport] = icmp.get(packet[ICMP].sport, 0) + 1
   name = packet[ICMP].sport
   icmp_count.append(name)
   icmpnum_count += 1
    

def rulebook_mal(ip, tcp, udp, icmp):
 rule_book_transfer = []
 rule_book_transfer.extend([ip, tcp, udp, icmp])
 rule_malious = { 0 : "4.150.223.104",
                  1 : '192.168.1.121'}
 for mal_train in ip.keys(): 
   for mal_rule in rule_malious.values():
     if mal_train == mal_rule:
         print("Block")
 
 for mal_train in tcp.keys(): 
   for mal_rule in rule_malious.values():
     if mal_train == mal_rule:
        print("Block")

 for mal_train in udp.keys(): 
   for mal_rule in rule_malious.values():
     if mal_train == mal_rule:
         print("Block")

 for mal_train in icmp.keys(): 
   for mal_rule in rule_malious.values():
     if mal_train == mal_rule:
        print("Block")


def main():
 packet_callback(packet)
 techinal_info(packet)
 option = input("enable packet editor: ")
 if option == "y" or "Y":
  packet_editor(packet)
 record()
 rulebook_mal(ip, tcp, udp, icmp)
 
if __name__ == "__main__":
 main()

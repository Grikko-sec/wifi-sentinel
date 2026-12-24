"""합성 샘플 PCAP 생성 (자체 장비 내부 재생용). 사용: python tests/make_sample_pcap.py out.pcap"""
import sys
from scapy.all import ARP, DNS, DNSQR, Ether, IP, TCP, UDP, wrpcap

LOCAL, GW, T0 = "192.168.10.180", "192.168.10.1", 1_700_000_000.0


def build():
    pk = []
    def add(p, t): p.time = t; pk.append(p)
    add(Ether(src="00:00:5e:00:53:01", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=GW, hwsrc="00:00:5e:00:53:01", pdst=LOCAL), T0)
    for i in range(30):  # 포트스캔
        add(Ether(src="aa:aa:aa:aa:aa:01", dst="bb:bb:bb:bb:bb:02") / IP(src=LOCAL, dst="203.0.113.50") / TCP(sport=40000 + i, dport=1000 + i, flags="S"), T0 + 1 + i * 0.05)
    for i in range(3):
        add(Ether(src="aa:aa:aa:aa:aa:01", dst="bb:bb:bb:bb:bb:02") / IP(src=LOCAL, dst="168.126.63.1") / UDP(sport=50000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=f"www{i}.example.com")), T0 + 3 + i)
    add(Ether(src="de:ad:be:ef:00:01", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=GW, hwsrc="de:ad:be:ef:00:01", pdst=LOCAL), T0 + 10)
    return pk


if __name__ == "__main__":
    wrpcap(sys.argv[1], build())

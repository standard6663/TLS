from netfilterqueue import NetfilterQueue
import socket
from scapy.all import IP, TCP, sniff
from functools import partial
import struct
from scapy.all import raw
import subprocess
import re
from bcc import BPF
import pyroute2
import ctypes as ct
import os
import subprocess

# eBPF program code
with open("tc_egress.c", 'rb') as e:
    bpf_txt = e.read()
 
def load_and_attach_bpf():
    # Compile and load eBPF program
    b = BPF(text=bpf_txt)
    fn = b.load_func("tc_modify_dst_ip", BPF.SCHED_CLS)

    ipr = pyroute2.IPRoute()
    device = "br0"  # Replace with your device name
    idx = ipr.link_lookup(ifname=device)[0]

    # Ensure the device is up
    ipr.link('set', index=idx, state='up')

    # Add clsact qdisc if not already added
    try:
        ipr.tc("add", "clsact", idx)
    except Exception as e:
        print(f"clsact qdisc already exists on {device}: {e}")

    # Attach BPF program to qdisc
    ipr.tc("add-filter", "bpf", idx, ":1", fd=fn.fd, name=fn.name,
           parent="ffff:fff3", classid=1, direct_action=True)

    # Print message to indicate successful attachment
    print(f"Attached BPF program to {device} on egress")

def remove_bpf():
    device = "br0"  # Replace with your device name
    try:
        subprocess.run(["sudo", "tc", "filter", "del", "dev", device, "egress"], check=True)
        print(f"Removed BPF program from {device} on egress")
    except subprocess.CalledProcessError as e:
        print(f"Failed to remove BPF program: {e}")

if __name__ == "__main__":
    try:
        load_and_attach_bpf()
        input("Press Enter to detach the BPF program and exit...")
    finally:
        remove_bpf()
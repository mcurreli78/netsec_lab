from scapy.all import rdpcap, load_layer
from scapy.layers.inet import IP, TCP

#loading the HTTP layer to parse HTTP fields and headers in scapy
load_layer("http")

#extracting the TCP Timestamp value (TSval) from packet options
def get_tsval(pkt):
    for o in pkt[TCP].options:
        if o[0] == "Timestamp":
            return o[1][0]
    return None

#loading the packet capture file
f = rdpcap("C:/Users/curre/Downloads/capture-1.pcap")

nat_pkts = []
flag = "netsec{"
fragments = set()
admin = 0

#finding the admin's login request
for pkt in f:
    if TCP in pkt and IP in pkt:
        try:
            if pkt.Method == b'POST' and pkt.Path == b'/admin/login':
                admin = pkt
        except AttributeError:
            pass

#filtering all packets sharing the same NAT public source IP address
for pkt in f:
    if TCP in pkt and IP in pkt:
        if pkt[IP].src == admin[IP].src:
            nat_pkts.append(pkt)


timestamps = []
times = []

#collecting TSval and arrival times from packets on the same TCP sport
for pkt in nat_pkts:

    if pkt[TCP].sport == admin[TCP].sport and pkt != admin:
        ts = get_tsval(pkt)
        if ts is not None:
            timestamps.append(ts)
            times.append(float(pkt.time))

#computing and rounding the host's clock tick frequency
m = (timestamps[-1] - timestamps[0]) / (times[-1] - times[0])
m = round(m, -3)

#extracting the reference TSval from the admin packet
tval_admin = get_tsval(admin)


#identifying packets matching the expected TSval progression
for pkt in nat_pkts:
    try:
        if b'X-Trace' in pkt.Unknown_Headers:
            tval = get_tsval(pkt)
            if tval is not None:
                #predicting the expected TSval
                tval_prev = tval_admin + m * (float(pkt.time) - float(admin.time))

                #checking if the observed TSval falls within the allowed tolerance
                if abs(tval - tval_prev) <= 20:
                    fragments.add(pkt.Unknown_Headers[b'X-Trace'].decode("utf-8"))

    except AttributeError:
        pass

#sorting the fragments index and concatenating the hex values
for f in sorted(fragments):
    _, hexa = f.split("-")
    flag += hexa

print(flag + "}")

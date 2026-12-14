import subprocess

path = r"C:\Users\curre\Downloads\capture-4.pcap"
HEADER_LEN = 48
MIC_LEN = 8

#function to compute the bitwise XOR of two bytes
def xor_bytes(a, b):
    length = min(len(a), len(b))
    result = bytearray(length)
    for i in range(length):
        result[i] = a[i] ^ b[i]
    return bytes(result)

#loading the known P1 used for key stream cancellation
with open("expense-form.txt", "rb") as f:
    known_file = f.read()

#extracting sender MAC, PN and encrypted payload from non-retry frames
cmd = [
    "tshark", "-r", path,
    "-Y", "wlan.fc.protected == 1 && wlan.fc.retry == 0",
    "-T", "fields",
    "-e", "wlan.ta",
    "-e", "wlan.ccmp.extiv",
    "-e", "data.data",
]
output = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

packets_by_pn = {}

for line in output.splitlines():
    parts = line.split("\t")
    if len(parts) < 3 or not parts[1] or not parts[2]:
        continue

    sender_mac, pn, data_hex = parts[0], parts[1], parts[2]
    #stripping the 48-bytes headers and 8-bytes MIC to isolate the payload
    raw_bytes = bytes.fromhex(data_hex.replace(":", ""))
    tcp_payload = raw_bytes[HEADER_LEN:-MIC_LEN]

    if len(tcp_payload) > 0:
        key = (sender_mac, pn)
        if key not in packets_by_pn:
            packets_by_pn[key] = []
        packets_by_pn[key].append(tcp_payload)

#checking frame pairs sharing the same MAC and PN
for (sender_mac, pn), payloads in packets_by_pn.items():
    if len(payloads) >= 2:
        #recovering P2
        c1, c2 = payloads[0], payloads[1]
        p2_guess = xor_bytes(xor_bytes(c1, c2), known_file)

        if b"netsec" in p2_guess:
            print(p2_guess.decode("ascii"))
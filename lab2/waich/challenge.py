import subprocess

path = r"C:\Users\curre\Downloads\capture-2.pcap"
mw_domain = "syncbridge.example"

#function to run tshark with a display filter and extract a specific field
def run_tshark(display_filter, field):
    cmd = [
        "tshark",
        "-r", path,
        "-Y", display_filter,
        "-T", "fields",
        "-e", field,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout.splitlines()


def main():
    #extracting the malware's JA4 fingerprint from the known C2 domain connection
    ja4_matches = run_tshark(
        f'tls.handshake.extensions_server_name contains "{mw_domain}"',
        "tls.handshake.ja4",
    )

    ja4_matches = "".join(ja4_matches)

    #filtering all TLS ClientHello packets sharing the same JA4 fingerprint
    results = run_tshark(
        f'tls.handshake.ja4 == "{ja4_matches}"',
        "tls.handshake.extensions_server_name"
    )

    #extracting the first six characters of each matched SNI
    for i in range(len(results)):
        results[i] = results[i][:6]

    result = "".join(results)
    flag = "netsec{" + result + "}"

    print(flag)

if __name__ == "__main__":
    main()
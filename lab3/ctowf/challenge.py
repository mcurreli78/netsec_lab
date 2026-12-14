import subprocess

path = r"C:\Users\curre\Downloads\capture-3.pcap"
passphrase = "Acme856402"

#function to run tshark with a display filter and extract specific field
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
    #retrieving the BSSID associated with the target SSID
    bssids = run_tshark(
        display_filter= 'wlan.ssid == "Acme-WiFi"',
        field= "wlan.bssid"
    )

    bssid = bssids[0]
    print(bssid)

    #finding all clients station MAC addresses with the BSSID
    stations = run_tshark(
        display_filter= f"eapol && wlan.sa == {bssid}",
        field= "wlan.da"
    )

    stations = set(stations)
    print(stations)

    valid_stations = []

    #filtering stations that completed a valid 4-way handshake and exchanged encrypted frames
    for st in stations:
        eapol_pkts = run_tshark(
            display_filter=f"eapol && wlan.bssid == {bssid} && wlan.addr == {st}",
            field="wlan_rsna_eapol.keydes.key_info"
        )
        protected_pkts = run_tshark(
            display_filter=f"wlan.bssid == {bssid} && wlan.addr == {st} && wlan.fc.protected == 1",
            field="frame.number"
        )

        if len(eapol_pkts) >= 4 and len(protected_pkts) > 0:
            valid_stations.append(st)

    print("Station valide:", valid_stations)

    #decrypting the traffic using the recovered passphrase and inspecting HTTP requests
    cmd = [
        "tshark",
        "-r", path,
        "-o", "wlan.enable_decryption:TRUE",
        "-o", f'uat:80211_keys:"wpa-pwd","{passphrase}:Acme-WiFi"',
        "-Y", "http.request",
        "-V"
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    print(result.stdout)


if __name__ == "__main__":
    main()
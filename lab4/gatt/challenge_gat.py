from scapy.all import *
from scapy.contrib.rtr import PDU_TYPE
from scapy.layers.bluetooth4LE import BTLE, BTLE_RF, BTLE_DATA, L2CAP_Hdr, BTLE_ADV_IND, BTLE_ADV, BTLE_CONNECT_REQ
from scapy.layers.bluetooth import ATT_Hdr, EIR_CompleteLocalName, ATT_Read_By_Type_Response, ATT_Handle_Value_Notification


#loading the capture
f = rdpcap("C:/Users/curre/Downloads/capture-5.pcap")

#finding the AdvA of ENV-MeetingRoom
for pkt in f:
    if BTLE_ADV_IND in pkt :

        for i in pkt[BTLE_ADV_IND].data:
            if EIR_CompleteLocalName in i and i[EIR_CompleteLocalName].local_name == b'ENV-MeetingRoom':
                address = pkt[BTLE_ADV_IND].AdvA

#retrieving the connection AA from the CONNECT_IND packet
for pkt in f:
    if BTLE_ADV in pkt and pkt[BTLE_ADV].PDU_type == 5: #CONNECT_IND
        if BTLE_CONNECT_REQ in pkt and pkt[BTLE_CONNECT_REQ].AdvA == address:
            access_addr = pkt[BTLE_CONNECT_REQ].AA
            break

#inspecting ATT_Read_By_Type_Response packets to find the gatt_handle
for pkt in f:
    if BTLE_DATA in pkt and ATT_Hdr in pkt and pkt[BTLE].access_addr == access_addr:
        if ATT_Read_By_Type_Response in pkt:
            for e in pkt[ATT_Read_By_Type_Response].handles:
                if e.value[3:] == bytes.fromhex("6e400001b5a3f393e0a9e50e24dc4179")[::-1]:
                    gatt_handle = int.from_bytes(e.value[1:3],"little")
                    print(gatt_handle)

seqs = {}

#filtering Handle Value Notification packets matching the AA and gatt_handle
for pkt in f:
    if ATT_Handle_Value_Notification in pkt and pkt[ATT_Handle_Value_Notification].gatt_handle == gatt_handle:
        if pkt[ATT_Hdr].opcode == 0x1b and BTLE in pkt and pkt[BTLE].access_addr == access_addr:
            seq = int.from_bytes(pkt[ATT_Handle_Value_Notification].value[:2], "little")
            value = pkt[ATT_Handle_Value_Notification].value[2:].decode()

            seqs[seq] = value


log = "".join(seqs[k] for k in sorted(seqs))
print(log)
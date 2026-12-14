import socket
import threading

#specifyng ip address and port
bind_ip = "0.0.0.0"
bind_port = 9001

#creating tcp socket
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

#associating the ip address and port with the socket descriptor
server.bind((bind_ip, bind_port))

#server is listening for incoming connections
server.listen()

shared_dict = {}


#management of access to the shared variable dict
lock = threading.Lock()


#this function hanles incoming client requests (with threads)
def handle_client(client_socket):

    #buffer to keep track of read packets
    buffer = ""


    while True:

        #checking if the buffer is empty or if there is a processable command (ends with "\n")
        if buffer == "" or ("\n" not in buffer) :

            #reading 1024 bytes from the socket
            request = client_socket.recv(1024)
            print(f"[+] Received: {request}")

            #if the request is empty then the connection terminates
            if request == b"":
                break

            #adding the segment to the buffer
            buffer += request.decode("utf-8")

        #checking if there are any commands
        if "\n" in buffer:

            #reading an entire command
            ind = buffer.index("\n")
            c = buffer[:ind]

            #sending messages to the socket
            if c == "PING":
                client_socket.send("PONG\n".encode())
            elif c.startswith("ECHO "):
                response = c[5:] + "\n"
                client_socket.send(response.encode())
            elif c.startswith("SET "):

                key_value = c[4:].split(" ", 1)
                if len(key_value) == 2:
                    key, value = key_value
                    #locking access to the shared variable
                    with lock:
                        shared_dict[key] = value
                    client_socket.send("OK\n".encode())
                else:
                    client_socket.send("ERR\n".encode())
            elif c.startswith("GET "):
                key = c[4:]

                with lock:
                    if key in shared_dict:
                        
                            s = shared_dict[key] + "\n"
                            client_socket.send(s.encode())
                    else:
                        client_socket.send("NOT_FOUND\n".encode())
            else:
                client_socket.send("ERR\n".encode())

            #maintaining the remaining unprocessed data
            buffer = buffer[ind+1:]

    client_socket.close()

while True:

    #accepting an incoming client connection
    client, addr = server.accept()
    print(f"[+] Accepted connection from: {addr[0]}:{addr[1]}")

    client_handler = threading.Thread(target=handle_client, args=(client,))
    client_handler.start()
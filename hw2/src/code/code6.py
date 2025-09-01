from lib import Packet

#===============
# problem a
#===============
import random
from pwn import *

r = remote('cns.csie.org', 18001)

def get_server_keys():
    server_keys = {}
    for _ in range(4):
        key = r.recvline().decode()
        parts = key.split("is ")
        server_name = parts[0].split("of ")[1].strip()
        key_str = parts[1].strip(" ()\n")
        n = int(key_str.split(", ")[0])
        e = int(key_str.split(", ")[1])
        server_keys[server_name] = (n, e)
    return server_keys

def get_my_keys():
    r.recvuntil(b"Your public key is ")
    public_key_str = r.recvuntil(b")").decode().strip("()")
    public_n, public_e = map(int, public_key_str.split(", "))
    
    r.recvuntil(b"Your private key is ")
    private_key_str = r.recvuntil(b")").decode().strip("()")
    private_n, private_d = map(int, private_key_str.split(", "))

    my_keys = {
        'public': (public_n, public_e),
        'private': (private_n, private_d)
    }
    
    return my_keys

threshold = 100
server_keys = get_server_keys()
my_keys = get_my_keys()
r.recvuntil(b"Wait for 3 seconds to start ...\n")
# print("Server keys:", server_keys)
# print("My keys:", my_keys)
print('processing ...')

packet_buffer = []
continue_flag = True
while continue_flag:
    last_msg = ''
    for _ in range(threshold):
        # try receiving a packet
        msg = r.recvline().decode().strip("\n")
        if msg.startswith('CNS'):
            print(msg)
            continue_flag = False
            break

        # decrypt the packet and build the next packet
        msg = bytes.fromhex(msg)
        packet = Packet(msg)
        send_to, next_cipher = packet.decrypt_server((my_keys['private'][0], my_keys['private'][1]))
        packet_buffer.append((send_to, next_cipher.data.hex()))

        last_msg = msg

    random.shuffle(packet_buffer)
    for packet in packet_buffer:
        r.sendline(f"({packet[0]}, {packet[1]})")
    
    packet_buffer = []

#===============
# problem b
#===============
from pwn import *

r = remote('cns.csie.org', 18002)

num_server = 10
server_keys = []
for _ in range(num_server + 1):
    msg = r.recvline().decode()
    parts = msg.split(" is ")
    keys = parts[1].strip("()\n").split(", ")
    server_keys.append((int(keys[0]), int(keys[1])))
print(f"Server keys: {server_keys}")

r.recvuntil(b'should be ')
msg = r.recv().decode()
routes = msg.split(", where")[0].strip("[]").split(', ')
routes = [int(route) for route in routes]

msg = 'Give me flag, now!'
packet = Packet.create(msg.encode(), server_keys[10])
routes = routes[::-1]
for i in range(1, len(routes)):
    packet.add_next_hop(routes[i-1], server_keys[routes[i]])
r.sendline(packet.data.hex().encode())

#===============
# problem c, d
#===============
from pwn import *

r = remote('cns.csie.org', 18004)

def parse_pk(msg: str):
    # print(msg, end='')
    parts = msg.split(" is ")
    key = parts[1].strip("()\n").split(", ")
    return (int(key[0]), int(key[1]))


keys = []
for i in range(22):
    msg = r.recvline().decode()
    keys.append(parse_pk(msg))
r.recvline()
msg = r.recvline().decode()
public_key = parse_pk(msg)
msg = r.recvline().decode()
private_key = parse_pk(msg)
print(r.recv().decode())
print(f'keys: {keys}')
print(f'Public key: {public_key}')
print(f'Private key: {private_key}')

routes = []
for i in range(20):
    routes.append([22, i])

# record route
# for i in range(20):
#     msg = f'{i}, hello'.encode()
#     packet = Packet.create(msg, public_key)
#     for j in range(0, len(routes[i])-1):
#         packet.add_next_hop(routes[i][j], keys[routes[i][j+1]])
#     msg = f'({routes[i][-1]}, {packet.data.hex()})'.encode()

#     for _ in range(9):
#         r.sendline(msg)

# mixes = []
# for i in range(5):
#     res = r.recvline().decode().strip('\n')
#     # print('res bytes:', res)
#     packet = Packet(bytes.fromhex(res))
#     res = packet.decrypt_client(private_key).decode()
#     # print('res:', res)

#     mix = int(res.split(', ')[0])
#     mixes.append(mix)

#     # discard duplicates
#     for _ in range(8):
#         r.recvline()

# record exact route
# maintain 8 packets in each mix, and then wait for 10 seconds
# for each round in range(5), for each mix, send 1 packet, receive with timeout
# if timeout, back to maintain 8 packets; else, append exact route
msgs = []
for i in range(20):
    msg = f'{i}, hello'.encode()
    packet = Packet.create(msg, public_key)
    for j in range(0, len(routes[i])-1):
        packet.add_next_hop(routes[i][j], keys[routes[i][j+1]])
    msg = f'({routes[i][-1]}, {packet.data.hex()})'.encode()
    msgs.append(msg)

    for j in range(8):
        r.sendline(msg)

sleep(12)

exact_mix = []
found = False
for _ in range(5):
    for i in range(20):
        # print(f'current: {i}')
        if found:
            found = False
            break
        
        r.sendline(msgs[i])
        res = r.recvline(timeout=0.05)
        if not res:
            # reset
            r.sendline(msgs[i])
            for _ in range(10):
                r.recvline()
            for _ in range(8):
                r.sendline(msgs[i])
        else:
            res = res.decode().strip('\n')
            packet = Packet(bytes.fromhex(res))
            res = packet.decrypt_client(private_key).decode()
            # print('res:', res)
            mix = int(res.split(', ')[0])
            exact_mix.append(mix)
            # print(f'mix: {mix}')

            # reset
            for _ in range(8):
                r.recvline()
            for _ in range(8):
                r.sendline(msgs[i])
            found = True
print(f'exact_mix: {exact_mix}')
# r.interactive()

for i in range(20):
    r.sendline(msgs[i])
    r.sendline(msgs[i])
    for _ in range(10):
        r.recvline()

# report
# msg = f'REPORT {mixes[0]} {mixes[1]} {mixes[2]} {mixes[3]} {mixes[4]}'
msg = f'REPORT-EXACT {exact_mix[0]} {exact_mix[1]} {exact_mix[2]} {exact_mix[3]} {exact_mix[4]}'
print('msg:', msg)
r.sendline(msg.encode())
print(r.recv().decode())

r.interactive()
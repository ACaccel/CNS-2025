from pwn import *
from Crypto.Util.number import getRandomRange, inverse, bytes_to_long
from math import gcd

def get_r_s(cmd, g, p, sk):
    while True:
        k = getRandomRange(2, p - 2)
        if gcd(k, p - 1) == 1:
            break

    m = bytes_to_long(cmd.encode())
    cur_r = pow(g, k, p)
    k_inv = inverse(k, p - 1)
    cur_s = (k_inv * (m - sk * cur_r)) % (p - 1)

    return cur_r, cur_s

def register(user_id=1):
    msg = f'{user_id}:register:1:1'
    print(msg)
    r.sendline(msg.encode())

    res = r.recvline().decode()
    print(res)
    user_id = res.split(' ')[1].strip()
    pair = res.split('as secret! ')[1].strip('()\n')
    g = int(pair.split(', ')[0])
    p = int(pair.split(', ')[1])
    sk = int(pair.split(', ')[2])

    return user_id, g, p, sk

def history(user_id, sk):
    # a = g^r mod p
    # w = c*sk + r
    # verigy g^w mod p == pk^c * a mod p
    msg = f'{user_id}:history:1:1'
    r.sendline(msg.encode())
    print(msg)
    print(r.recv().decode(), end='')
    cur_r = 1
    msg = pow(g, cur_r, p)
    r.sendline(str(msg).encode())
    print(msg)

    print(r.recvuntil(b'c = ').decode(), end='')
    c = r.recvline().decode().strip()
    print(c)
    print(r.recv().decode(), end='')
    w = int(c) * sk + cur_r
    r.sendline(str(w).encode())
    print(w)

    return c

#============================================

r = remote('cns.csie.org', 31338)
print(r.recv().decode(), end='')

# register
user_id, g, p, sk = register()
# print(f'User ID: {user_id}')
# print(f'g: {g}')
# print(f'p: {p}')
# print(f'sk: {sk}')
print(r.recv().decode(), end='')

# list
cmd = 'list'
cur_r, cur_s = get_r_s(cmd, g, p, sk)
msg = f'{user_id}:{cmd}:{cur_r}:{cur_s}'
print(msg)
r.sendline(msg.encode())
print(r.recvline().decode())

user_1337_res = r.recvline().decode()
print(user_1337_res, end='')
user_1337_res = user_1337_res.split(': ')[2].strip('()\n').split(', ')
g_1337, p_1337, pk_1337 = int(user_1337_res[0]), int(user_1337_res[1]), int(user_1337_res[2])

user_0_res = r.recvline().decode()
print(user_0_res, end='')
user_0_res = user_0_res.split(': ')[2].strip('()\n').split(', ')
g_0, p_0, pk_0 = int(user_0_res[0]), int(user_0_res[1]), int(user_0_res[2])

print(r.recv().decode(), end='')

# history
history(user_id, sk)
history_list = []
responses = r.recv().decode().split('\n')
for res in responses:
    history_list.append(res.split(':'))
history_list = history_list[1:-2]

# patch_notes
# cmd = 'patch_notes'
# cur_r, cur_s = get_r_s(cmd, g, p, sk)
# msg = f'{user_id}:{cmd}:{cur_r}:{cur_s}'
# print(msg)
# r.sendline(msg.encode())
# print(r.recv().decode(), end='')

# help
cmd = 'help'
cur_r, cur_s = get_r_s(cmd, g, p, sk)
msg = f'{user_id}:{cmd}:{cur_r}:{cur_s}'
print(msg)
r.sendline(msg.encode())
print(r.recv().decode())

r.interactive()
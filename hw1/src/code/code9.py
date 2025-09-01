from pwn import *
import hashpumpy
import base64

r = remote('cns.csie.org', 13333)
print(r.recvuntil(b'commands').decode())
r.sendlineafter(b'> ', 'b64 on'.encode())
print(r.recvuntil(b'Base64 encoding enabled').decode())
r.sendlineafter(b'> ', 'help get'.encode())
print(r.recvuntil(b'get README.md ').decode(), end='')
old_sha = r.recvuntil(b'\n').decode().strip()
print(old_sha)

old_name = b'README.md'
appended_name = b'/../FLAG'
key_len = 32

new_sha, new_msg = hashpumpy.hashpump(old_sha, old_name, appended_name, key_len)
print('new_sha:', new_sha)
print('new_msg:', new_msg)

new_msg = base64.b64encode(new_msg)
r.sendlineafter(b'> ', b'get ' + new_msg + b' ' + new_sha.encode())
flag = r.recvline()
flag = base64.b64decode(flag).decode()
print('flag:', flag)

r.close()
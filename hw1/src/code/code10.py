def get_msg_and_iv(msg: bytes = b''):
    msg = base64.b64encode(msg)
    r.recvuntil(b'> ')
    # print(r.recvuntil(b'> ').decode(), end='')
    r.sendline(b'1')
    r.recv()
    # print(r.recv().decode(), end='')
    r.sendline(msg)
    # print(msg.decode())
    res = r.recvline().decode()
    # print(res)

    try:
        res = res.split(': ')[1].strip('() \n')
        emsg_b64, iv_str = res.split(', ')
        emsg_b64 = emsg_b64.strip('b\'')
        iv = int(iv_str)
        return emsg_b64, iv
    except:
        print('Error: cannot get encrypted message and iv')
    
#================================================================================================
# get flag 1
# guest_iv_new = (A * guest_iv + B) % M
#================================================================================================
from Crypto.Util.number import inverse
from Crypto.Util.number import long_to_bytes, bytes_to_long
from pwn import *

print('Solving flag 1...')

r = remote('cns.csie.org', 38877)
emsg1, iv1 = get_msg_and_iv()
emsg2, iv2 = get_msg_and_iv()
emsg3, iv3 = get_msg_and_iv()

# solve A, B
M = 140316801594179297596681777516170317687251620078491208767144284617470947290264686217239733770991108076821092007453234352637336921739095657201829544187245491929521891814497272210349996461005715833258163092796900395492361024754160346126865804486390644806910715219742587984792909704644340773897835314625765591871
diff1 = (iv2 - iv1) % M
diff2 = (iv3 - iv2) % M
A = (diff2 * inverse(diff1, M)) % M
B = (iv2 - A * iv1) % M

# solve flag1
tmp = iv1
for _ in range(1001):
    tmp = ((tmp - B) * inverse(A, M)) % M
flag1 = long_to_bytes(tmp)

#================================================================================================
# get flag 2
# case: predictable iv
# 1. use modified msg to get the location of watermark
# 2. get the location of watermark ending
# 3. guess the cipher after the watermark
#================================================================================================
from Crypto.Random import get_random_bytes
from Crypto.Util.number import long_to_bytes, bytes_to_long
from Crypto.Random.random import randint
import base64
import string

print('Solving flag 2...')

def get_modified_msg_and_iv(msg: bytes, iv: int, A: int, B: int, M: int):
    next_iv = (A * iv + B) % M
    iv_16_extended = long_to_bytes(iv)[:16]
    next_iv_16_extended = long_to_bytes(next_iv)[:16]
    modified_msg_16 = bytes(a ^ b ^ c for a, b, c in zip(msg[:16], iv_16_extended, next_iv_16_extended))
    modified_msg = modified_msg_16 + msg[16:]
    cipher, iv = get_msg_and_iv(modified_msg)
    return cipher, iv

# parameters
watermark = b'||watermark:'
n = 5
padding = b'a' * (16 - len(watermark))
padding_16n = b'a' * 16 * n
watermark_padding = padding + watermark

# get the location of watermark ending
msg_old = padding_16n + padding
cipher_old, iv = get_msg_and_iv(msg_old)

msg_new = padding_16n + watermark_padding
cipher_new, iv = get_modified_msg_and_iv(msg_new, iv, A, B, M)
print(f'msg_old: {msg_old}')
print(f'msg_new: {msg_new}, len(msg): {len(msg_new)}')
print(f'cipher_old: {cipher_old}')
print(f'cipher_new: {cipher_new}')
print()

# location of watermark ending
min_len = min(len(cipher_old), len(cipher_new))
last_match_index = -1
for i in range(min_len):
    if cipher_old[i] == cipher_new[i]:
        last_match_index = i 
    else:
        break
print(f'last_match_index: {last_match_index}')

# guess flag2
flag2 = b''
ref_msg = padding_16n + padding
test_msg = padding_16n + watermark_padding
cur_byte = last_match_index
charset = string.printable[:-6]

print('Guessing flag2...')
for _ in range(4 + 16 * n):
    # print(f'flag2: {flag2.decode()}')
    if len(flag2) > 0 and flag2.decode()[len(flag2)-1] == '}':
        break

    ref_msg = ref_msg[1:]
    test_msg = test_msg[1:]
    found = False
    for ch in charset:
        guess_msg = test_msg + ch.encode()
        old_cipher, old_iv = get_msg_and_iv(ref_msg)
        tmp_cipher, tmp_iv = get_modified_msg_and_iv(guess_msg, old_iv, A, B, M)
        if tmp_cipher[:cur_byte] == old_cipher[:cur_byte]:
            # print(f'old_cipher: {old_cipher}')
            # print(f'tmp_cipher: {tmp_cipher}')
            # print(f'ref_msg: {ref_msg}, len(ref_msg): {len(ref_msg)}')
            # print(f'guess_msg: {guess_msg}, len(guess_msg): {len(guess_msg)}')
            # print(f'ch: {ch}')
            test_msg += ch.encode()
            flag2 += ch.encode()
            found = True
            break
        # sleep(0.1)
    if not found:
        print('Error: cannot find the next byte')
        break

print(r.recv().decode())
r.sendline(b'4')
print(r.recv().decode())

# print flags
# print(f"A = {A}")
# print(f"B = {B}")
print(f"flag1 = {flag1.decode()}")
print(f"flag2 = {flag2.decode()}")
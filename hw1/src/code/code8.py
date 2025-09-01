from pwn import *

r = remote('cns.csie.org', 44399)

def read_param(c_str):
    print(r.recvuntil(c_str).decode(), end='')

    param = r.recvline().decode().strip()
    print(param)
    return param

def read_rsa():
    n = int(read_param(b'[i] n = '))
    e = int(read_param(b'[i] e = '))
    len_m = int(read_param(b'[i] len(m) = '))
    len_padding = int(read_param(b'[i] len(padding) = '))
    c = int(read_param(b'[i] c = '))
    return n, e, len_m, len_padding, c

# c = pow(bytes_to_long(m + get_random_bytes(padding_len)), e, n)
# round 1: just factorize n
from sympy import factorint
from Crypto.Util.number import long_to_bytes

n, e, len_m, len_padding, c = read_rsa()

factors = factorint(n)
p = list(factors.keys())[0]
q = list(factors.keys())[1]
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(c, d, n)
m = long_to_bytes(m)
print('plaintext:', m.decode())
r.sendlineafter(b'>>> ', m)

# round 2: low exponent attack (sometimes failed)
from sympy import integer_nthroot

n, e, len_m, len_padding, c = read_rsa()

m, exact = integer_nthroot(c, e)
if exact:
    m = bytes.fromhex(hex(m)[2:])
    print('plaintext:', m.decode())
    r.sendlineafter(b'>>> ', m)
else:
    print('Round 2: Fixing plaintext...')

    # suppose m^e > n but c = m*e + kn with k is a small integer
    fix_m, fix_exact = 0, False
    for k in range(1, 100):
        fix_m, fix_exact = integer_nthroot(c + k * n, e)
        if fix_exact:
            break
    
    if fix_exact:
        m = bytes.fromhex(hex(fix_m)[2:])
        print('plaintext:', m.decode())
        r.sendlineafter(b'>>> ', m)
    else:
        print('Round 2: Failed to decrypt')

# round 3: low public exponent attack
from sympy import mod_inverse

e = int(read_param(b'[i] e = '))
len_m = int(read_param(b'[i] len(m) = '))
len_padding = int(read_param(b'[i] len(padding) = '))
n1 = int(read_param(b'[i] n1 = '))
c1 = int(read_param(b'[i] c1 = '))
n2 = int(read_param(b'[i] n2 = '))
c2 = int(read_param(b'[i] c2 = '))
n3 = int(read_param(b'[i] n3 = '))
c3 = int(read_param(b'[i] c3 = '))

def CRT(pairs):
    N = 1
    res = 0
    for _, n in pairs:
        N *= n
    for c, n in pairs:
        Ni = N // n
        Mi = mod_inverse(Ni, n)
        res += c * Ni * Mi
    return res % N

n = [n1, n2, n3]
c = [c1, c2, c3]
res = CRT(list(zip(c, n)))
m, exact = integer_nthroot(res, e)
if exact:
    m = bytes.fromhex(hex(m)[2:])
    print('plaintext:', m.decode())
    r.sendlineafter(b'>>> ', m)
else:
    print('Round 3: Failed to decrypt')

# round 4: use pollard p-1 attack on n
import math
from Crypto.Util.number import long_to_bytes, inverse

def pollard_p_1(n, B=10000, a=2):
    if n % a == 0:
        return a

    if math.gcd(a, n) > 1:
        return math.gcd(a, n)

    for j in range(2, B):
        a = pow(a, j, n)
        d = math.gcd(a - 1, n)
        if 1 < d < n:
            return d
        if d == n:
            break
    return None

n, e, len_m, len_padding, c = read_rsa()

factor = pollard_p_1(n, B=100000)
if factor is None:
    print("increase B to find factor")
else:
    p = factor
    q = n // p
    phi = (p - 1) * (q - 1)
    d = inverse(e, phi)
    # print("p =", p)
    # print("q =", q)
    # print("d =", d)
    
    m_pad = pow(c, d, n)
    m_pad_bytes = long_to_bytes(m_pad)
    expected_length = len_m + len_padding
    m_pad_bytes = m_pad_bytes.rjust(expected_length, b'\x00')
    
    m = m_pad_bytes[:len_m]
    # print("Recovered m:", m)
    print('plaintext:', m.decode())
    r.sendlineafter(b'>>> ', m)

# round 5:
from Crypto.Util.number import long_to_bytes, inverse
import math

n = int(read_param(b'[i] n = '))
len_m = int(read_param(b'[i] len(m) = '))
len_padding = int(read_param(b'[i] len(padding) = '))
e1 = int(read_param(b'[i] e1 = '))
c1 = int(read_param(b'[i] c1 = '))
e2 = int(read_param(b'[i] e2 = '))
c2 = int(read_param(b'[i] c2 = '))

# Extended Euclidean Algorithm
def extended_gcd(a, b):
    if b == 0:
        return (1, 0)
    else:
        x1, y1 = extended_gcd(b, a % b)
        x, y = y1, x1 - (a // b) * y1
        return x, y

gcd = math.gcd(e1, e2)
if gcd != 1:
    print('e1 and e2 are not coprime')
a, b = extended_gcd(e1, e2)
if a < 0:
    c1 = inverse(c1, n)
    a = -a
if b < 0:
    c2 = inverse(c2, n)
    b = -b
m = (pow(c1, a, n) * pow(c2, b, n)) % n
flag = long_to_bytes(m)
print('plaintext:', flag.decode())
r.sendlineafter(b'>>> ', flag)

# round 6: 

n = int(read_param(b'[i] n = '))
e = int(read_param(b'[i] e = '))
len_m = int(read_param(b'[i] len(m) = '))
len_padding = int(read_param(b'[i] len(padding) = '))
c1 = int(read_param(b'[i] c1 = '))
c2 = int(read_param(b'[i] c2 = '))

r.interactive()
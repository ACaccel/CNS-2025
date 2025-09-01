from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa
from Crypto.Util.number import inverse
from math import isqrt

# parse certificate
with open("./code1_asset/server_cert.bin", "rb") as f:
    cert_data = f.read()

cert = x509.load_der_x509_certificate(cert_data, backend=default_backend())
public_key = cert.public_key()

if isinstance(public_key, rsa.RSAPublicKey):
    numbers = public_key.public_numbers()
    n = numbers.n
    e = numbers.e
    # print(f"Modulus (n): {(n)}")
    # print(f"Exponent (e): {e}")
else:
    raise ValueError("Parse key failed")

# Fermat factorization of certificate of the server
def fermat_factor(n):
    a = isqrt(n)
    if a * a < n:
        a += 1
    b2 = a*a - n
    while not isqrt(b2)**2 == b2:
        a += 1
        b2 = a*a - n
    b = isqrt(b2)
    p = a - b
    q = a + b
    return p, q

p, q = fermat_factor(n)
phi = (p-1)*(q-1)
d = inverse(e, phi)
# print(f"p: {p}")
# print(f"q: {q}")
# print(f"d: {d}")

# decrypt PreMasterSecret, read client random
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5

key = RSA.construct((n, e, d, p, q))
cipher = PKCS1_v1_5.new(key)

with open("./code1_asset/premaster.bin", "rb") as f:
    encrypted = f.read()
    # print(f"Encrypted PreMasterSecret: {encrypted.hex()}")

premaster_secret = cipher.decrypt(encrypted, b'\x00')
print(f"PreMasterSecret: {premaster_secret.hex()}")

with open("./code1_asset/client_random.bin", "rb") as f:
    client_random = f.read()
    print(f"ClientRandom: {client_random.hex()}")

# write key.log for wireshark to decrypt the message
with open("./code1_asset/key.log", "wb") as f:
    f.write(b"PMS_CLIENT_RANDOM ")
    f.write(client_random.hex().encode())
    f.write(b" ")
    f.write(premaster_secret.hex().encode())
    f.write(b"\n")

# input("Now go to Wireshark, select key.log as Pre-Master Secret log to see the content of application data" \
#       " Find and Paste rootCA to ./code1_asset/rootCA.key, and then press enter...")

# modify rootCA.key content
with open("./code1_asset/rootCA.key", "rb") as f:
    rootCA = f.read().decode()

rootCA = rootCA.replace("\\x0a", "\n")
with open("./code1_asset/rootCA.key", "w") as f:
    f.write(rootCA)

print("Now go inside the directory ./code1_asset, execute ./connect.sh to see the flag")
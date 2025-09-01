from Crypto.Cipher import AES

class AES_Wrapper:
    def __init__(self, key, iv):
        self.key = key
        self.iv = iv

    def pad(self, m):
        length = 16-len(m) % 16
        return m + chr(length + 8).encode()*length
    
    def encrypt(self, m):
        cipher = AES.new(self.key, AES.MODE_CBC, self.iv)
        return cipher.encrypt(self.pad(m))
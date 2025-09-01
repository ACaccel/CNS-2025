from Crypto.Util.number import getStrongPrime
from Crypto.Random.random import randint
from typing import Tuple
import math

class ElgamalKey:
    def __init__(self, g: int, p: int, pk: int, sk: int):
        self._g = g
        self._p = p
        self._pk = pk
        self._sk = sk

    def get_public_key(self, ) -> Tuple[int, int, int]:
        return (self._g, self._p, self._pk)
    
    def get_private_key(self, ) -> Tuple[int, int, int]:
        return (self._g, self._p, self._sk)

class ElgamalAlgorithm:
    def generate_key() -> ElgamalKey:
        p = getStrongPrime(1024)
        g = 3

        sk = randint(1, p - 2)
        pk = pow(g, sk, p)
        
        return ElgamalKey(g, p, pk, sk)

    def encrypt(g: int, p: int, pk: int, m: int) -> Tuple[int, int]:
        y = randint(1, p - 2)
        s = pow(pk, y, p)
        c1 = pow(g, y, p)
        c2 = (m * s) % p

        return (c1, c2)

    def decrypt(g: int, p: int, sk: int, c1: int, c2: int) -> int:
        s = pow(c1, sk, p)
        m = (c2 * pow(s, -1, p)) % p

        return m

    def sign(g: int, p: int, sk: int, m: int) -> Tuple[int, int]:
	'''
	TODO: implement elgamal sign algorithm
	'''
	raise NotImplementedError('TODO')

    def verify(g: int, p: int, pk: int, r: int, s: int, m: int) -> bool:
        if not (0 < r < p and 0 < s < (p - 1)):
            return False
        
        lhs = pow(g, m, p)
        rhs = (pow(pk, r, p) * pow(r, s, p)) % p

        return lhs == rhs

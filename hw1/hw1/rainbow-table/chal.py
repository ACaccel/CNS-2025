#!/bin/python3
import hashlib
from random import randint
from time import time
import sys

AMPLIFY_SIZE = 10000
CHALLENGE_NUM = 1000

class EffectiveWordlist:
    """
    This class is responsible for reading the base word list from a file,
    computing the effective word list length, and providing words by their effective index.
    """
    def __init__(self, wordlist_file, amplify_size=AMPLIFY_SIZE):
        with open(wordlist_file, 'r') as f:
            self.base_wordlist = f.read().splitlines()
        self.amplify_size = amplify_size
        self.effective_len = len(self.base_wordlist) * self.amplify_size

    def __len__(self):
        """Allows using len(effective_wordlist) to get the effective length."""
        return self.effective_len

    def get_word(self, index):
        base_index = index // self.amplify_size
        suffix = index % self.amplify_size
        width = len(str(self.amplify_size - 1))
        return self.base_wordlist[base_index] + f"{suffix:0{width}d}"

wordlist_path = "10-million-password-list-top-1000000.txt"
effective_wordlist = EffectiveWordlist(wordlist_path)

def hash_func(word):
    """Compute the SHA512 hash of (word + 'CNS25')."""
    return hashlib.sha512((word + "CNS25").encode()).digest()


with open("flag.txt", 'r') as infile:
    flag = infile.read().strip()


# Select CHALLENGE_NUM unique passwords.
choices = set()
while len(choices) < CHALLENGE_NUM:
    candidate = effective_wordlist.get_word(randint(0, len(effective_wordlist) - 1))
    choices.add(candidate)

# Create the challenge hashes by computing the salted hash for each choice.
challenge = [hash_func(choice).hex() for choice in choices]
print(f"[*] Challenge: {','.join(challenge)}")

begin = time()
answer = input("[*] Please give me the passwords (separated with ','): ").strip()
if time() - begin > 300:
    print("[!] Sorry, you are too slow")
    sys.exit()

got_passwords = set(answer.split(","))

if len(got_passwords) > CHALLENGE_NUM:
    print(f"[!] No cheating! You can only provide at most {CHALLENGE_NUM} passwords.")
    sys.exit()

# Check that all provided passwords are valid pre-images and that at least 10% are provided.
if got_passwords <= choices and len(got_passwords) >= CHALLENGE_NUM * 0.1:
    print(f"[*] Yeah! Here's the flag: {flag}")
else:
    print("[!] Sorry, no flag for you")
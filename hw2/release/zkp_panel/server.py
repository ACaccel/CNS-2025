#!/usr/bin/python3.8

import signal
import time
from Crypto.Util.number import bytes_to_long
from typing import List, Tuple
from user import User
from secret import FLAG, PATCH_NOTES, root, server_admin
from utils import ElgamalAlgorithm
from binascii import unhexlify
import random
import hashlib

MAX_USER_ID_BIT_LENGTH = 32

random.seed(time.time()) # Ensure random is secure this time! 

def alarm(second):
    def handler(signum, frame):
        print('You need to be faster...')
        exit()
    signal.signal(signal.SIGALRM, handler)
    signal.alarm(second)

def H(*args):
    sha512 = hashlib.sha512()
    for arg in args:
        sha512.update(str(arg).encode())
    output = unhexlify(sha512.hexdigest())
    return int.from_bytes(output, 'big')

class Server:
    def __init__(self, ):
        self.users: List[User] = [root, server_admin]
        self.available_cmds = ['help', 'register', 'list', 'history', 'patch_notes', 'get_flag', 'exit']

    def record_user_input(self, user_id: int, user_input: str):
        user = [i for i in self.users if i.user_id == user_id]
        if len(user) == 0:
            return
        
        user = user[0]
        user.history.append(user_input)

    def parse_user_input(self, user_input: str) -> Tuple[bool, int, str, int, int]:
        try:
            user_id, cmd, r, s = user_input.split(':')
            return (200, int(user_id), cmd, int(r), int(s))
        except:
            return (404, 0, '', 0, 0)

    def run_cmd(self, user_id: int, cmd: str, r: int, s: int):
        if cmd not in self.available_cmds:
            print('Invalid command!')
            return

        if cmd == 'help':
            self.help()
        elif cmd == 'exit':
            print('bye bye!')
            exit()
        elif cmd == 'register':
            self._register()
        elif cmd == 'history':
            self._history(user_id)
        else:
            if self._verify_signature(user_id, cmd, r, s):
                if cmd == 'list':
                    self._list()
                elif cmd == 'patch_notes':
                    self._patch_notes()
                elif cmd == 'get_flag':
                    if user_id != 1337:
                        print('You are not authorized to get the flag!')
                    else:
                        self._get_flag()
            else:
                print('Signature Error! You are probably hacker! Get out of my server ><')
                exit()
    
    def help(self, ):
        print('''
help            : Get Usage Description
register        : Register a new user
list            : List all registered users
history         : Show the history of the user
patch_notes     : Show the patch notes
get_flag         : Get the flag
exit            : Exit the server
              
Example Usage:
> <user_id>:<cmd>:<signature_r>:<signature_s>
> 1:register:1:1
> 1337:get_flag:1337:1337
        ''')
    
    def _register(self, ):
        user_id = random.getrandbits(MAX_USER_ID_BIT_LENGTH)
        # make sure user_id is unique
        while True:
            if user_id not in [i.user_id for i in self.users]:
                break
            print('opps! user_id is not unique! Generating new user_id...')
            user_id = random.getrandbits(MAX_USER_ID_BIT_LENGTH)
        
        new_user = User(user_id, ElgamalAlgorithm.generate_key())

        if len(self.users) > 1000:
            print('Server is full! Please come back later!')
            exit()
        
        self.users.append(new_user)
        print(f'User {new_user.user_id} has been registered! Here is your private key (g, p, sk) in integer form, kept it as secret! {new_user.key.get_private_key()}')

    def _list(self, ):
        print('Here is the list of registered users:')
        for user in self.users:
            print(f'User ID: {user.user_id}, Public Key (g, p, pk): {user.key.get_public_key()}')

    def _history(self, user_id: int):
        user = [i for i in self.users if i.user_id == user_id]
        if len(user) == 0:
            print('User not found! You probably brute forcing...')
            exit()
        
        user = user[0]
        print('Prove that you have the secret key of history owner!')

        user_g, user_p, user_pk = user.key.get_public_key()
        if self._zero_knowledge_proof(user_g, user_p, user_pk):
            print('Here is the history of the user:')
            for history in user.history:
                print(history)
        else:
            print('Ahhh, I see..., you trying to pretend to be someone right? Get out of my server!')
            exit()

    def _patch_notes(self, ):
        print(PATCH_NOTES)
    
    def _get_flag(self, ):
        print('Hi Admin! Here\'s the encrypted flag! You knows the server key right? ><')
        g, p, pk = server_admin.key.get_public_key()
        print(ElgamalAlgorithm.encrypt(g, p, pk, bytes_to_long(FLAG)))

    def _verify_signature(self, user_id: int, cmd: str, r: int, s: int) -> bool:
        # find user with user_id
        user = [i for i in self.users if i.user_id == user_id]
        if len(user) == 0:
            print('User not found! You probably brute forcing...')
            exit()
        
        user = user[0]
        
        return ElgamalAlgorithm.verify(user.key.get_public_key()[0], 
                                       user.key.get_public_key()[1], 
                                       user.key.get_public_key()[2], 
                                       r, 
                                       s, 
                                       bytes_to_long(cmd.encode()),
                                      )

    def _zero_knowledge_proof(self, g: int, p: int, pk: int) -> bool:
        try:
            a = int(input('a = '))
            assert a > 0 and a < p
        except:
            print('Invalid Input! You are weird! Bye!')
            exit()
        
        c = random.randint(2, p - 2)
        print('c =', c)

        try:
            w = int(input('w = '))
        except:
            print('Invalid Input! You are weird! Bye!')
            exit()
        
        if pow(g, w, p) == (pow(pk, c, p) * a) % p:
            return True
        return False

def print_banner():
    print('Welcome to the Zero Knowledge Proof Panel v1.0.2! While we are developing function to allow user sign/verify the messages/signatures for free, you still can use this panel! Enjoy!')
    print()

def main():
    alarm(600)

    # print banner
    print_banner()

    # create server
    server = Server()

    # print usage
    server.help()

    while True:
        user_input = input('> ').strip('\n')
        status, user_id, cmd, r, s = server.parse_user_input(user_input)
        server.record_user_input(user_id, user_input)
        if status == 404:
            print('Parsing Error! Please follow the protocol! Check out help commands!')
            continue
        server.run_cmd(user_id, cmd, r, s)
        print('-----------------------------------')

if __name__ == '__main__':
    main()

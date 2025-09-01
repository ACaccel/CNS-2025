#!/usr/bin/python3

import signal
from secret import FLAG1, FLAG2, sub_licences, print_secret_flag
from random_generator import Random_Generator
from guest_aes_wrapper import AES_Wrapper as Guest_AES_Wrapper
from Crypto.Util.number import long_to_bytes, bytes_to_long
from Crypto.Random.random import randint
from Crypto.Random import get_random_bytes
import base64

def alarm(second):
    def handler(signum, frame):
        print('You need to be faster....')
        exit()
    signal.signal(signal.SIGALRM, handler)
    signal.alarm(second)

def print_banner():
    print('Welcome to the CNSymmCrypto Service! We provided basic SecURe AES encryption service for our guest with watermark! To remove the watermark, you have to subscribe to our service!')

def print_choice():
    print('Please select your action: ')
    print('1. Encrypt Messages with watermark (Guest)')
    print('2. Encrypt Messages without watermark (Subscriber only!)')
    print('3. Ask for flag')
    print('4. Exit')

def main():

    print_banner()
    alarm(300)

    M = 140316801594179297596681777516170317687251620078491208767144284617470947290264686217239733770991108076821092007453234352637336921739095657201829544187245491929521891814497272210349996461005715833258163092796900395492361024754160346126865804486390644806910715219742587984792909704644340773897835314625765591871
    A = randint(2, M - 1)
    B = randint(2, M - 1)

    rng = Random_Generator(bytes_to_long(FLAG1), A, B, M)
    rng.setup()
    guest_key = get_random_bytes(16)

    while True:
        print_choice()
        recv = input('> ').strip()

        if recv == '1':
            try:
                message_b64 = input("Please input your message (in base64 format): ").strip()
                message = base64.b64decode(message_b64)
                
                formatted_message_with_watermark = message + b'||watermark:' + FLAG2
                guest_iv = rng.random()
                guest_cipher = Guest_AES_Wrapper(guest_key, long_to_bytes(guest_iv)[:16])

                print(f'Here is your encrypted message (c, iv): ({base64.b64encode(guest_cipher.encrypt(formatted_message_with_watermark))}, {guest_iv})')
            except:
                print("Something went wrong... Please don't be hacker D:")
        elif recv == '2':
            try:
                licences_b64 = input("Please input your licences key (in base64 format): ").strip()
                licences = base64.b64decode(licences_b64)

                if licences in sub_licences:
                    print('Welcome back subscriber! Here is your service without watermark!')
                    message_b64 = input("Please input your message (in base64 format): ").strip()
                    message = base64.b64decode(message_b64)

                    guest_iv = rng.random()
                    guest_cipher = Guest_AES_Wrapper(guest_key, long_to_bytes(guest_iv)[:16])

                    print(f'Here is your encrypted message (c, iv): ({base64.b64encode(guest_cipher.encrypt(message))}, {guest_iv})')
                else:
                    print('Invalid licences key... Please subscribe to our service to get the licences key!')
            except:
                print("Something went wrong... Please don't be hacker D:")
        elif recv == '3':
            print_secret_flag()
        elif recv == '4':
            break
        else:
            print('Invalid choice... Probably spelling error ? D:')
        
        print(); print()
    
    print('Have a nice day! Bye~')

if __name__ == "__main__":
    main()
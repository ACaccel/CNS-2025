#!/usr/local/bin/python

import os
import base64
import hashlib
import secrets

import datetime

b64 = "off" # Base64 encoding mode
SECURE_PREFIX = secrets.token_hex(16).encode()


def generate_safe_file_access_key(filename: str) -> str:
    return hashlib.sha256(SECURE_PREFIX + filename.encode("latin")).hexdigest()


if __name__ == "__main__":
    print("Welcome to the CNS3 server!")
    print("Type 'help' for a list of commands")

    while True:
        line = input("> ")

        if line == "exit":
            break
        elif line == "help" or line.startswith("help "):
            if len(line.split(" ")) == 1:
                print("""Commands:
    help [<sub-command>]    - show help message
    ls                      - list files in the bucket
    b64 {on | off}          - enable or disable base64 encoding
    get <file> <key>        - get the file from the bucket
    put* <file>             - put the file to the bucket (* Not implemented)
    exit                    - exit the program""")
            else:
                subcommand = line.split(" ")[1]
                if subcommand == "b64":
                    print("""b64 {on | off} - enable or disable base64 encoding
    on  - enable base64 encoding for filename and content
    off - disable base64 encoding for filename and content""")
                elif subcommand == "get":
                    print(f"""get <file> <key> - get the file from the bucket
    file    - the file to get
    key     - the key to decrypt the file
            
    Example:
        get README.md {generate_safe_file_access_key("README.md")}""")
        elif line == "ls":
            for file in os.listdir("bucket"):
                path = os.path.abspath(os.path.join("bucket", file))
                fsize = os.path.getsize(path)
                if fsize < 1024:
                    fsize = f"{fsize}B"
                elif fsize < 1024 * 1024:
                    fsize = f"{fsize / 1024:.1f}K"
                else:
                    fsize = f"{fsize / 1024 / 1024:.1f}M"

                fctime = datetime.datetime.fromtimestamp(os.path.getctime(path))
                if fctime.year != datetime.datetime.now().year:
                    fctime = fctime.strftime("%b %d  %Y")
                else:
                    fctime = fctime.strftime("%b %d %H:%M")

                print(f"-r--r--r-- 1 CNS3 CNS3 {fsize} {fctime} {file}")
        elif line.startswith("b64 "):
            b64 = line.split(" ")[1]
            if b64 == "on":
                print("Base64 encoding enabled")
            elif b64 == "off":
                print("Base64 encoding disabled")
            else:
                print("Unknown option")
        elif line == "get" or line.startswith("get "):
            parts = line.split(" ")
            if len(parts) != 3:
                print("Invalid number of arguments")
                continue
            file = parts[1]

            if b64 == "on":
                file = base64.b64decode(file.encode()).decode('latin')

            key = parts[2]

            try:
                assert key == generate_safe_file_access_key(file)

                path = os.path.abspath(os.path.join("bucket", file))
                with open(path, "r") as f:
                    data = f.read()
                    if b64 == "on":
                        data = base64.b64encode(data.encode()).decode()
                    print(data)
            except AssertionError:
                print("Invalid key")
            except:
                print("File not found")
        elif line == "put" or line.startswith("put "):
            parts = line.split(" ")
            if len(parts) != 2:
                print("Invalid number of arguments")
                continue
            file = parts[1]
            
            print("Not implemented :P")
        else:
            print("Unknown command")
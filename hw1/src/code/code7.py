from pwn import *

r = remote('cns.csie.org', 44398)

###########
# warm up #
###########
print(r.recvuntil(b'[?] ').decode())
text = r.recvline()
print(text.decode())
num1 = int(text.decode().split(' ')[0])
num2 = int(text.decode().split(' ')[2])
r.sendlineafter(b'>>> ', str(num1 * num2).encode())
print(r.recvline().decode())
r.sendlineafter(b'>>> ', b'Classical crypto is super easy!')

###########
# round 1 #
###########
print(r.recvuntil(b'[i] c = ').decode())
c = r.recvline()
print(c.decode())
print(r.recvline().decode())
c = c[1:len(c)-2]

# print all possible caeser cipher by adding 1 to 26 to each character (a-z, A-Z)
possible_cases = []
for i in range(1, 27):
    case = ''
    for ch in c:
        if ch >= 97 and ch <= 122:
            case += chr((ch - 97 + i) % 26 + 97)
        elif ch >= 65 and ch <= 90:
            case += chr((ch - 65 + i) % 26 + 65)
        else:
            case += chr(ch)
    possible_cases.append(case)
for i, case in enumerate(possible_cases):
    print('Case', i+1, ':', case)

# user choose the case
idx = input('Enter the case number: ').strip()
r.sendlineafter(b'>>> ', possible_cases[int(idx)-1].encode())
print(possible_cases[int(idx)-1])

###########
# round 2 #
###########
print(r.recvuntil(b'[i] c = ').decode())
c = r.recvline()
print(c.decode())
print(r.recvline().decode())
c = c[1:len(c)-2]

# bacon cipher: split c into array of 5 characters, then convert each 5 characters to a real character
# a is represented by uppercase, b is represented by lowercase
c = c.decode().replace(' ', '').replace('!', '')
print(len(c))
c_list = []
for i in range(0, len(c), 5):
    tmp = c[i:i+5]
    for j in range(len(tmp)):
        if tmp[j].isupper():
            tmp = tmp[:j] + '1' + tmp[j+1:]
        else:
            tmp = tmp[:j] + '0' + tmp[j+1:]
    c_list.append(tmp)

# decode bacon cipher
bacon_table = bacon_table = {
    'AAAAA': 'A', 'AAAAB': 'B', 'AAABA': 'C', 'AAABB': 'D',
    'AABAA': 'E', 'AABAB': 'F', 'AABBA': 'G', 'AABBB': 'H',
    'ABAAA': 'I', 'ABAAB': 'J', 'ABABA': 'K', 'ABABB': 'L',
    'ABBAA': 'M', 'ABBAB': 'N', 'ABBBA': 'O', 'ABBBB': 'P',
    'BAAAA': 'Q', 'BAAAB': 'R', 'BAABA': 'S', 'BAABB': 'T',
    'BABAA': 'U', 'BABAB': 'V', 'BABBA': 'W', 'BABBB': 'X',
    'BBAAA': 'Y', 'BBAAB': 'Z', 'BBABA': '0', 'BBABB': '1',
    'BBBAA': '2', 'BBBAB': '3', 'BBBBA': '4', 'BBBBB': '5'
}
m = ''
for i in range(len(c_list)):
    m += bacon_table[c_list[i]]
print(m)

r.interactive()
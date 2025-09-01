# HW1 Report

## Handwriting

### 1. CIA

- confidentiality: 確保資料只能被授權的人存取, 避免資料外洩給未授權的人
  - example: 電子郵件透過帳號與密碼的機制, 如果設定的密碼沒有被外洩給別人知道, 就能確保只有知道帳號密碼的使用者可以閱讀與發送郵件
- integrity: 確保資訊是正確且沒有被篡改過的, 防止未授權人員對資料進行修改
  - example: 數位簽章利用公鑰私鑰, 發送者用私鑰簽署文件, 而接收者用公鑰驗證簽章, 如果資料被修改則驗證會失敗, 確保文件的完整性
- availability: 確保被授權的人有方法可以存取資料
  - example: cloudflare的提供其中一項功能包含DDOS的防護, 緩解服務不會因為被大量的未授權存取堵塞導致被授權人無法存取該服務

### 2. Hash Function

- one-wayness: 給定`y`, 確保在計算上找到一個`x`使得`y = H(x)`是不可行的
  - example: 在linux系統, 密碼經過SHA256等hash function儲存在本地, 使用者可以查看`/etc/shadow`的hash值, 但無法單純透過某種反函式反推出原本的密碼
- weak collision resistance: 給定`x`, 找到一個`x'`使得`x != x'`且`H(x) = H(x')`是不可行的
  - example: 在數位簽章, 假設攻擊者取得一份文件的簽章值, 他也無法針對該文件偽造出另一份不同的文件使得兩者的簽章相同
- strong collision resistance: 找到任意兩個不同的`x`, `x'`使得`H(x) = H(x')`是不可行的
  - 憑證授權(CA)利用該特性, 確保給予來自安全網站請求的憑證不會被惡意網站使用

### 3. Semantic Security

- E1(k, m) := 0 ∥ E(k, m)
  - 假設A1攻擊E1(k, m), A攻擊E(k, m), A1接收來自E1(k, m)的密文c1並產生c = c1[1:]傳給A, 則A1的輸出等於他接收到A的輸出
  
    <img src="image_3a.png" style="height: 30;" />
- E2(k, m) := E(k, m) ∥ parity(m)
  - 若m1有偶數個1, m2有奇數個1, 則attacker只要判斷ciphertext的最後一位是0或1即可知道是m1還是m2
- E3(k, m) := reverse(E(k, m))
  - 假設A3攻擊E3(k, m), A攻擊E(k, m), A3接收來自E3(k, m)的密文c3並產生c = reverse(c3)傳給A, 則A3的輸出等於他接收到A的輸出, 同樣的:
  
    <img src="image_3c.png" style="height: 30;" />
- E4(k, m) := E(k, reverse(m))
  - 假設A4攻擊E4(k, m), A攻擊E(k, m), A4接收來自E4(k, m)的密文c4並產生c = c4傳給A, A4的輸出等於他接收到A的輸出再做reverse, 因此:
  
    <img src="image_3d.png" style="height: 30;" />

### 4. RSA without n

由題目提供的兩個條件

<img src="image_4a.png" style="height: 60;" />

結合RSA的性質, 可以推導出

<img src="image_4b.png" style="height: 120;" />

kn = 上面兩式的最大公因數, 因此可以藉由得到的n值以及原有的d來解密c:

<img src="image_4c.png" style="height: 60;" />

### 5. Fun With DES

a. key whitening通常有兩個步驟:

- 在加密前用一個金鑰k1對明文m做XOR
- 在加密後用另一個金鑰k2對密文c做XOR

DES只有56-bits的長度，但再加上加密前與加密後的key whitening，可以增加需要猜測的金鑰總長度，增加brute force破解的複雜度。由於key whitening是單純的對明文與密文做XOR，因此不限於DES，也可以用在其他block cipher上。

b. 由於DESB只有執行key whitening的第二步驟，attacker只要猜測一個k或k2, 就可以透過`k2 XOR DESB()`或是`DESB() XOR DES()`得到另一個結果，因此DESB的安全性程度與DES相似。

<img src="image_5a.png" style="height: 30;" />

### 6. Hash Again, Again, and Again

a. method 1輸入的長度固定，而method 2的輸入由於是前一輪的hash output與m和s相接，因此domain size會變大而較能防止preimage與collision attack。除了這方面的原因，由於method 2的input形式，還需要考慮plaintext，使得破解難度較method 1高。

b. H的preimage resistance與H1的相同，因為將H加密後的hash值按照MD5與SHA1的長度切分成兩半，attacker只要找到所有可能的m set(假設有找到ollision)使得H1(m) = H的前半部分，再從m set中逐個比對H2(m)是否等於H的後半部分即可。

c. 假設存在一組m, m'與x使得hash結果如下圖，則`H1 XOR H2`會消去x，使得H(m) = H(m')而發生collision。
<img src="image_6a.png" style="height: 170;" />

## Capture The Flag

### 7. Simple Crypto

- flag: `CNS{1t_l0Oks_l!k3_yOuVe_B3<omE_@_cr7pt0_m@st3r!}`
- warmup: 單純把output的兩個數字相乘, 以及重複 "Classical crypto is super easy!"
- round1: 該題為 Caeser Cipher, 由於 shift 為隨機的, 所以透過列舉26種可能性並手動輸入句子有意義的 case index
- round2: 該題為 Bacon Cipher, 大寫代表`1`, 小寫代表`0`, 每五個為一個 chunk 並透過 bacon table 轉換
- round3: 該題為 Rail Fence Cipher, 創建一個二維matrix, 先依照 encode 的鋸齒狀路徑將有字符的位置標點 `*`, 然後左到右、上到下把 cipher 填入, 再依照 encode 路徑讀出 plaintext。由於 matrix 的 row 數為隨機的 (column = `len(c)`), 與round1相同列舉並手動輸入index
- round4: 該題為 Caeser Cipher 但每個字母的 shift 依照 pattern 改變, 該 pattern 為間隔定量長度的字母順序相差定量的 shift, 並且每次 `c1`, `m1` 的 shift 參數都不同, 因此先透過找出 pattern 並建表 `shift_table`, 然後將 `c2` 依照 `shift_table` 得到 `m2`
- final: 將 flag 透過 base64 decode 即可

### 8. Simple RSA

- flag1: `CNS{R$4_1s_$UP3R_Dup3R_e4Sy!!!!!!!}`
- flag2: 
- round1, 直接分解`n`: 由於`n`只有39個bytes的長度, 並且`padding`的長度為0, 因此可以使用`sympy`的`factorint`函式直接分解`n`, 根據得到的`p`和`q`算出`d`並直接解密`c`得到`m`(因為`len(padding) = 0`)
- round2, Low exponent attack: 觀察題目可以發現`m^e`約略是`2^(440*7) = 2^3080`, 而n的大小約略是`2^4096`, 也就是`m^e < n`, 並且`padding`的長度為0, 因此可以使用Low exponent attack, 直接將`c`開`e`次方即可得到`m`
- round3, Low Public Exponent Attack: 題目提供了n1~n3與c1~c3, 並且`n1`, `n2`, `n3`是互質的, 因此可以使用中國剩餘定理來解密, 並且`padding`的長度為0, 因此可以直接解密`c`得到`m`
- round4, Pollard p-1: 本題針對`n`做攻擊, 猜測`p`是由多個小根組成的, 因此先使用Pollard p-1的算法找到`p`, 接著就可以找到`q`與`d`, 解密`c`並移除`padding`得到`m`
- round5, Common Modulus Attack: 題目使用相同的`n`並提供不同的`e`與`c`, 因此可以利用共模攻擊, 首先確認`gcd(e1, e2) = 1`, 結合貝祖定理`a*e1 + b*e2 = gcd(e1, e2) = 1`, 利用擴展歐幾里得演算法可以求出`a`與`b`, 就可以計算`c1^a * c2^b  = m^(e1*a + e2*b) = m^1 = m mod n`從而解密得到`m`
- round6:

### 9. CNS3

- flag: `CNS{Maybe_1_sh0uld_u53_HMAC_f0R_the_key?}`
- `sha256(SECURE_PREFIX + filename.encode("latin"))`: 從指令`help get`可以得知`README.md`的hash值, 因此可以透過length extension attack來取得`README.md + padding + /../FLAG`的hash值
- `path = os.path.abspath(os.path.join("bucket", file))`: 這個function只會檢查最後等效的path是否合理, 因此像是`README.md${padding}/../FLAG`這樣的path是可以通過的, 即使直接在bash上其實是會報錯
- 綜合上述兩種特性, 利用library (hash pumpy)來進行length extension attack, 並將filename用b64 encode送給server, 取得的flag再透過base64 decode即可

### 10. CNSymmCrypto

- flag1: `CNS{lf5r_15_345y_70_6u355}`
  - 由於 server 有提供`iv`, 且前後一次提供的`iv`只做一次線性同餘(LCG), 因此只需要連續取得三份`iv`即可算出`A`和`B`, 然後再回推1000 + 1次 (`setup()` + 一次`random()`) 即可得到 `flag1`
  - 計算`A`, `B`:
  
    ```python
    diff1 = (iv2 - iv1) % M
    diff2 = (iv3 - iv2) % M
    A = (diff2 * modinv(diff1, M)) % M
    B = (iv2 - A * iv1) % M
    ```

  - 計算`flag1`:
  
    ```python
    iv = iv1
    for _ in range(1001):
        iv = ((iv - B) * modinv(A, M)) % M
    flag1 = long_to_bytes(iv)
    ```

- flag2: `CNS{cbc_pr3d1c74bl3_1v_15_d4n63r0u5}`
  - 由於在解flag1的部分我們已經知道`A`, `B`, 因此可以透過IV預測攻擊來取得`flag2`
  - 對齊block size並取得watermark結尾的index: 從source code可以知道block size是16, 並且watermark的長度為12, 因此進行兩次的encrypt messages, 第一次`msg = b'a' * 4`, 第二次`msg = (b'a' * 4 + b'||watermark:') xor IV xor IV_next`, `IV_next = (A * IV + B) % M`, 比較兩者cipher前面相同部份的長度即可得到watermark結尾的index (`end_of_watermark`)
  - 逐字還原flag2: 將`ref_msg`與`guess_msg`前面都加上足夠長的padding`b'a'`, 接著兩者逐字往左移位, 其中`guess_msg`的最後一位是要還原的字元, 猜測的字元集是ascii table, 若是`0 - end_of_watermark`的部分都相同, 代表猜測正確

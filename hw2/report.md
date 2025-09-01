# HW2 Report

## Handwriting

### 1. BGP

- problem a
  - AS4: 10.37.0.0/23 AS21->AS1->AS20->AS101->AS67
  - AS5: 10.37.0.0/23 AS67
  - AS6: 10.37.0.0/23 AS102->AS22->AS2->AS1->AS20->AS101->AS67
  - AS100: 10.37.0.0/23 AS20->AS101->AS67
- problem b
  - AS69 announces the network 10.37.0.0/24
  - AS4: 10.37.0.0/24 AS21->AS1->AS69
  - AS5: 10.37.0.0/24 AS22->AS2->AS1->AS69
  - AS6: 10.37.0.0/24 AS102->AS22->AS2->AS1->AS69
  - AS100: 10.37.0.0/24 AS20->AS1->AS69
- problem c
  - RPKI: 一個BGP的安全框架，提供對於IP, ASN等資源的授權證書，且上級網路管理單位可以作為trust anchor頒發證書給下級單位，公開提供給任何人查詢
  - ROA: 包含在RPKI簽發的證書內，內容包含Prefix, MaxLength, ASN等資訊，一樣提供公開查詢
  - ROV: ISP會部署RPKI Cache/Validator，定期從IANA往下順著各級單位下載證書，接著解析所有ROA，在Cache維護ROA的資料庫，最後啟動RTR server，把最新的驗證結果提供給router
- problem d
  - 對客戶:
    - import: 只接受在IRR上存在的prefix
    - export: 提供所有知道的單位存在在IRR上的prefix
  - 對peer:
    - import: 只接受在IRR上存在的prefix
    - export: 只提供自己與轄下客戶存在在IRR上的prefix
  - 對provider:
    - import: 全部接收
    - export: 只提供自己與轄下客戶存在在IRR上的prefix
- problem e
  - ASN: AS17716
  - path: AS17716->AS9505->AS3491

### 2. Station-to-Station (STS) Protocol

- problem a: identity misbinding attack是指attacker與P建立連線，但把連線資訊轉發給合法單位Q(使用自己的簽名)，並將C的簽名轉發給P，使得P以為是在和Q通訊，但Q認為是在和attacker通訊。題目中如果簽名沒有被k加密，則attacker可以直接構造出自己的簽名來跟Q通訊，達成identity misbinding的狀況。
- problem b: 假如attacker可以在不知道k的情況下強迫P加密任何訊息，則attacker在P返回Ek(sigma_P(a, b))時可以要求P改為加密Ek(sigma_A(a, b))，並轉發該密文給Q使其建立與attacker的連線，同時P也能建立與Q的連線。
- problem c: A為attacker，在以下情境:
  - A->Q: `a' = 1`, Q因此計算出session key `k = H(1^y) = H(1)`
  - A->P: `b' = 1`, P也因此得出session key `k = H(1^x) = H(1)`, 收到`Ek(sigma_A(1))`
  - 對於A來說，session key是已知的，並且由於RSA的`m = 1`由哪個private key來簽都長一樣，因此`Ek(sigma_A(1)) = Ek(sigma_Q(1))`，對P而言依然認為通訊的對象是Q
- problem d: B作為原本STS protocol的P和Q, 分別對傳送`g^x`, `g^y`, 和隨機的兩個密文給A, 當A在查詢random oracle H時, B要監控A的每筆查詢紀錄H(z), 而當A解出`g^ab`時, 查找紀錄中相對應的操作即可得到`g^ab`, 因此B的成功機率與A的成功機率相同

### 3. Nested encryption

#### problem a

![alt text](image-1.png)
![alt text](image.png)

在這個attack game裡，B預先知道k1的值並提供給A。由於bs=b，因此Pr[bs]=1，兩者的advantage相同

#### problem b

![alt text](image-2.png)
![alt text](image.png)

如同problem a的推導，只是B送給B'的訊息改成E(k0, mb)，且B知道的key從k1改成k0並提供給A。

### 4. Secret sharing

### 5. Multipath Key Exchange

- problem a
  - 針對A-P在不同線路上的攻擊有兩種狀況:
    - A (A1-B1), P (A2-B2): A可以修改`g^x, g^y`而無法修改`Nc, Ns, H(Nc, g^x, Ns, g^y)`。由於A2-B2的線路是P的工作且只能竊聽，無法修改`H(Nc, g^x, Ns, g^y)`，因此client端收到的hash值與他自己運算的結果不一致而會被client端被發現
    - A (A2-B2), P (A1-B1): A可以修改`Nc, Ns, H(Nc, g^x, Ns, g^y)`而無法修改`g^x, g^y`。這次A能修改hash值，但同時也只能修改`Nc, Ns`(原本即是一次性隨機生成)而無法更動`g^x, g^y`，因此基於Diffie-Hellman本身的安全性，A-P無法竊聽或在不被兩端發現的前提下修改往後建立起來的通訊
  - 綜合以上兩種情況，A-P無法在不被client端發現的情況下執行MITM攻擊，或是被Diffie-Hellman的安全性所限制
- problem b
  - A/A可以各自修改兩個線路上的變數，然而他們不能在key exchange protocol過程中交換修改資訊，`H(Nc, g^x, Ns, g^y)`的值無法與`g^x, g^y`的修改同步協調，因此hash值的不一致性仍然會被client端發現
- problem c
  - A-A的情況擁有全部的控制權修改所有變數，相當於在A1, A2與B1, B2的中間充當key exchange protocol的轉發者，因此Adversary可以自行設定與計算已知的`g, x, y, H(Nc, g^x, Ns, g^y)`並分別發送給B1, B2以及A1, A2，而client端與server端都不會知道接收到的變數是來自Adversary，因此這個protocol在這種攻擊情境下是不安全的

## Capture The Flag

### 6. So Anonymous, So Hidden

- problem a
  - flag: `CNS{Y0u_Ar3_A_g00D_m1x3R}`
  - 利用`lib.py`內的`decrypt_server()`將ciphertext解密成`send_to`和`next_cipher`, 並且`T`設為`100`將packet存在buffer並shuffle後再一起傳回去
- problem b
  - flag: `CNS{b0X_1n_B0x_=_b0xC3pTi0n}`
  - 根據`lib.py`內的`decrypt_server()`與`decrypt_client()`的邏輯，分別完成反向操作的`add_next_hop()`與`create()`, 接著先用Bob的`pk`打包packet (`create()`), 然後依照反向順序的routes逐個`add_next_hop(route)`
- problem c
  - flag: `CNS{3V3_fell_aSl33P_1N_CLaZz_S0_th1S_1s_A_sl33P3r_ATtaCk!}`
  - 首先建立20個routes的封包，每個route的路徑是個別經過20個mix以及自己(`[i, 22]`)，並且封包內容為帶有mix index標記的訊息。接著同步發送各自的封包各9次(因為threshold=10)，再觀察自己能收到哪五個封包，讀取該封包的內容即可知道Alice使用的mix
- problem d
  - flag: `CNS{D1D_Y0U_u53_5l33p3R_4774Ck_0r_71m1Ng_4n4LY515?}`
  - 與上題類似，但是只發送封包8次，接著等10秒後(Alice發送封包後)，總共重複以下動作5次:
    - 逐個對每個mix發送1次封包
    - 如果該mix有response，代表當前Alice的封包在該mix上
    - 不管有無response，操作完後都必須維持自己有8個封包在各個mix上

### 7. ZKP-Panel

### 8. OAo CNS oAO

- problem a: JWT認證機制是一種stateless的身份驗證方式，逐漸取代傳統的session。伺服器會在用戶登入後產生一個JWT token(利用伺服器的密鑰或私鑰加密)給用戶，之後用戶的每次request都附帶該JWT token，伺服器收到request後會利用密鑰或公鑰來驗證簽章的正確性來驗證用戶身份。
- problem b:
  - flag: `CNS{jw7_b0dy_15_n07_53cr37!!!!}`
  - 利用guest/guest登入後，在瀏覽器Cookie的部分可以找到token，再利用提供的public key解密後，其中一個欄位即是flag

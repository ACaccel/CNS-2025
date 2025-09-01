# HW3 Report

## Capture The Flag

### 1. TLS

- flag: `CNS{0h_N0_w34K_R$4_k3y_Ag4IN}`
- 透過wireshark觀察pcap的內容，可以發現兩端在進行TLS handshake。首先先利用Fermat Factorization破解server的certificate，得到`n, e, d, p, q`後解密PreMasterSecret，結合client random產生一個key.log，將key.log丟給wireshark來解密TLS的內容，可以得到帳號密碼與rootCA.key
- 接著產生一組client rsa私鑰與對應的憑證簽署請求(CSR)，將該CSR利用rootCA的憑證與私鑰簽署得到合法的客戶端憑證，再利用該憑證、client私鑰、與CA憑證連接到server登入，即可輸入指令取得flag

### 3. Welcome To Fuzzing

- problem a
  - 觀察`addStudent()`以及`Struct{...} Student`，可以發現程式使用`scanf()`來讀取輸入並寫入到`Student`，因此只要讀入的字串大到覆蓋到stack上的return address，就可以觸發segmentation fault
  ![alt text](image.png)
- problem b
  - Mutation-based v.s. Generation-based
    - Mutation-based: 先蒐集一群合法的sample input，再對其進行隨機字元翻轉、刪插字串等變異來產生新的測試輸入，因此資料生成速度較快，但可能生成大量無效或早期便被reject的輸入
    - Generation-based: 需要先定義語法/文法/結構等，再根據這些定義來生成測試輸入，因此較能進入到深層邏輯的測試，然而因為需要事先建立定義模型及維護，因此開發成本較高
  - 在小題a中的，該程式為copilot生成的且規模極小，input深度也只有兩層(`choice`和`addStudent()`)，對於輸入的結構或類型沒有太多的要求與文法限制，因此mutation-based的input比較適合此情況
- problem c
  - reference AFL tool: <https://github.com/AFLplusplus/AFLplusplus>
  - vulnerability 1

    AFL發現的第一個crash是`id:000000,sig:11,src:000000,time:11,execs:41,op:quick,pos:4`，以下是對應的ASAN輸出：

    ```bash
    Invalid version!
    AddressSanitizer:DEADLYSIGNAL
    =================================================================
    ==82994==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x563f3641a0c5 bp 0x7ffc4db23670 sp 0x7ffc4db23630 T0)
    ==82994==The signal is caused by a WRITE memory access.
    ==82994==Hint: address points to the zero page.
        #0 0x563f3641a0c5 in LtHakAY1litACzbWxS7uJDyA6KSf331u /AFLplusplus/work/app.c:6966
        #1 0x563f36341ea2 in main /AFLplusplus/work/app.c:7603
        #2 0x7ff10c376d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f)
        #3 0x7ff10c376e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f)
        #4 0x563f36342694 in _start (/AFLplusplus/work/app_asan+0xb694)

    AddressSanitizer can not provide additional info.
    SUMMARY: AddressSanitizer: SEGV /AFLplusplus/work/app.c:6966 in LtHakAY1litACzbWxS7uJDyA6KSf331u
    ==82994==ABORTING
    ```

    根據該輸出，vulnerability來自於以下這行`LtHakAY1litACzbWxS7uJDyA6KSf331u()`內的程式碼：

    ```c
    #line 6964-6966
    memcpy((void */* __restrict  */)k6QemCWn, (void const   */* __restrict  */)(((HCAHWzK0 + 4) + 4) + 4), (size_t )shcqEyhD);
    *(k6QemCWn + shcqEyhD) = (char )'\000';
    ```

    在這行程式碼中，`k6QemCWn`是destination pointer，而`HCAHWzK0`是source pointer，`shcqEyhD`是要複製的大小。由於crash是由無效的記憶體寫入引起的，因此可能是因為針對`*(k6QemCWn + shcqEyhD)`的無效的記憶體區域位置嘗試寫入`'\000'`造成的
  - vulnerability 2

    AFL發現的第二個crash是`id:000007,sig:06,src:000008,time:613368,execs:2086366,op:havoc,rep:61`，以下是對應的ASAN輸出：

    ```bash
    AddressSanitizer:DEADLYSIGNAL
    =================================================================
    ==83003==ERROR: AddressSanitizer: stack-overflow on address 0x7ffc79805000 (pc 0x7feab48c8573 bp 0x7ffc79803630 sp 0x7ffc79802f30 T0)
    AddressSanitizer:DEADLYSIGNAL
    AddressSanitizer: nested bug in the same thread, aborting.
    ```

    根據該輸出，vulnerability來自於stack overflow，這通常是因為遞迴函式沒有適當的終止條件或是過深的遞迴導致stack空間耗盡。由於這個crash沒有提供具體的程式碼行號，因此需要進一步檢查程式碼中可能導致stack overflow的部分。
  - vulnerability 3

    AFL發現的第三個crash是`id:000009,sig:06,src:000009,time:905460,execs:2661004,op:havoc,rep:11`，以下是對應的ASAN輸出：

    ```bash
    ==83006==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffc506df890 at pc 0x55fee5bbf3ec bp 0x7ffc506dee90 sp 0x7ffc506de618
    WRITE of size 2118 at 0x7ffc506df890 thread T0
        #0 0x55fee5bbf3eb in scanf_common(void*, int, bool, char const*, __va_list_tag*) (/AFLplusplus/work/app_asan+0x433eb)
        #1 0x55fee5bc0053 in __interceptor___isoc99_vscanf (/AFLplusplus/work/app_asan+0x44053)
        #2 0x55fee5bc0166 in __interceptor___isoc99_scanf (/AFLplusplus/work/app_asan+0x44166)
        #3 0x55fee5b86d8c in main /AFLplusplus/work/app.c:7646
        #4 0x7fb4117d7d8f  (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f)
        #5 0x7fb4117d7e3f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f)
        #6 0x55fee5b87694 in _start (/AFLplusplus/work/app_asan+0xb694)

    Address 0x7ffc506df890 is located in stack of thread T0 at offset 2144 in frame
        #0 0x55fee5b8648f in main /AFLplusplus/work/app.c:7534

      This frame has 5 object(s):
        [32, 33) 'S5tRUBnj' (line 7537)
        [48, 49) 'UO35csAO' (line 7538)
        [64, 65) 'LyORVHZY' (line 7539)
        [80, 81) 'W3dBgBv6' (line 7540)
        [96, 2144) 'DQpRkK4h' (line 7536) <== Memory access at offset 2144 overflows this variable
    HINT: this may be a false positive if your program uses some custom stack unwind mechanism, swapcontext or vfork
          (longjmp and C++ exceptions *are* supported)
    SUMMARY: AddressSanitizer: stack-buffer-overflow (/AFLplusplus/work/app_asan+0x433eb) in scanf_common(void*, int, bool, char const*, __va_list_tag*)
    Shadow bytes around the buggy address:
      0x10000a0d3ec0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3ed0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3ee0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3ef0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3f00: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
    =>0x10000a0d3f10: 00 00[f3]f3 f3 f3 f3 f3 f3 f3 f3 f3 f3 f3 f3 f3
      0x10000a0d3f20: f3 f3 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3f30: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3f40: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3f50: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0x10000a0d3f60: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
    Shadow byte legend (one shadow byte represents 8 application bytes):
      Addressable:           00
      Partially addressable: 01 02 03 04 05 06 07 
      Heap left redzone:       fa
      Freed heap region:       fd
      Stack left redzone:      f1
      Stack mid redzone:       f2
      Stack right redzone:     f3
      Stack after return:      f5
      Stack use after scope:   f8
      Global redzone:          f9
      Global init order:       f6
      Poisoned by user:        f7
      Container overflow:      fc
      Array cookie:            ac
      Intra object redzone:    bb
      ASan internal:           fe
      Left alloca redzone:     ca
      Right alloca redzone:    cb
      Shadow gap:              cc
    ==83006==*ABORTING*
    ```

    根據該輸出，vulnerability來自於以下程式碼內`scanf()`的使用：

    ```c
    # line 7646
    scanf((char const   */* __restrict  */)"%s", DQpRkK4h);
    ```

    `scanf()`在讀取輸入時沒有對輸入的大小進行檢查，`DQpRkK4h`的大小是`2048 bytes (96 ~ 2144)`，而實際寫入了`2118 bytes`，超過了陣列的範圍使得後面的stack空間被覆蓋，因此導致了stack buffer overflow
  - problem d
    - flag:

### 4. DDoS

- problem a
  - first wave: 時間範圍大約為10:29 ~ 13:02，來源AS依照流量排序如下:
    - 4134: China Telecom
    - 3462: HiNet
    - 36907: TVCabo Angola
    - 749: DoD Network Information Center
  - second wave: 時間範圍大約為13:17 ~ 14:01，來源AS依照流量排序如下:
    - 3462: HiNet
    - 12874: Fastweb
    - 328029: Web Telecom Services (PTY)
- problem b
  - 使用的port與protocol如下:
    - 1900/ssdp (UDP)
    - 0 (UDP)
    - 53/domain (UDP)
- problem c
  - DDoS攻擊期間，會有很明顯的流量高峰或每秒封包數，並且可以透過Akvorado的filter找出各個AS流量或port/protocal在當天的分佈情形，大量且集中於高峰期間的流量通常是DDoS攻擊的跡象
- problem d
  - 在第一波DDoS attack發生時，TWNOG主動切斷與多個大型ISP (AS10133 ΤΡΙΧ RS1, AS10133 ΤΡΙΧ RS2, AS32934 Meta, AS6939 HE Transit) 的BGP session，藉此切斷大部分DDoS的流量
    ![alt text](image-1.png)
  - 第一波攻擊的流量主要經過HE Transit來到達TWNOG，而在切斷與HE Transit的連線後，第二波攻擊改經由FOX到達，而該AS並不在第一波後的封鎖名單中。同時在下圖也能看到隨後透過DDoS blackhole來緩解來自FOX RS1, FOX RS2, HE Peering, DongFong等AS的流量
    ![alt text](image-2.png)
    ![alt text](image-3.png)
- problem e
  - 163.20.60.0: 新北市新莊區新莊國民小學
  - 203.64.83.0: 財團法人慈濟大學
  - 140.115.35.0, 140.115.7.0, 140.115.53.0, 140.115.170.0, 140.115.6.0: 國立中央大學
  - 163.20.107.0: 新北市私立南強高級工商職業學校
  - 163.20.85.0: 新北市三重區正義國民小學
  - 140.135.111.0: 中原大學
  - 120.105.86.0: 私立明新科技大學
- problem f
  - operator of the smplifier servers:
    - 關閉或限制部分UDP服務(1900/ssdp等)
    - 限制單一來源的請求速率上限
  - network administrator of the victim's network:
    - 設置流量域值或自動封鎖規則，在偵測到異常高流量時自動限速或封鎖可疑來源
    - 利用BGP blackhole的方式將流量導向空路由等

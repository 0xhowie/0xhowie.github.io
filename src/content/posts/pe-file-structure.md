---
title: "Understanding Windows PE File Structure"
description: "Đi qua từng phần của một file PE, từ DOS Header, PE Signature, COFF File Header, Optional Header, Data Directories, Section Table đến Import và Export Table, kiểm chứng bằng file tự build và một parser Python thuần."
pubDate: 2026-12-18
category: windows-internals
tags:
  - Windows
  - PE
  - Reverse Engineering
---

Mỗi lần double-click một file `.exe`, Windows phải trả lời ngay mấy câu hỏi: nạp file này vào chỗ nào trong bộ nhớ, chạy lệnh đầu tiên ở đâu và chương trình cần những DLL nào, hàm nào trong DLL đó?

Và câu trả lời không nằm ở đâu xa. Nó được ghi sẵn trong phần đầu của chính file đó, theo một định dạng tên là **PE (Portable Executable)**. Bài này mình sẽ phân tích định dạng ấy từng phần một và mọi con số trong bài đều được kiểm chứng trên file thật.

## 1. Giới thiệu

PE là định dạng chung của file thực thi trên Windows: `.exe`, `.dll`, `.sys` (driver), `.scr`, `.cpl`, `.ocx`, `.efi`…. Nó kế thừa từ định dạng COFF của Unix. Chữ "Portable" ở đây nghĩa là dùng được trên nhiều kiến trúc CPU (x86, x64, ARM64), chứ không phải chạy được trên nhiều hệ điều hành. Trong bài, khi mình nói "image" là nói về một file PE đã được nạp vào bộ nhớ.

Hiểu PE có ích ở cả hai phía:

- **Reverse engineering:** biết bắt đầu đọc code từ đâu (entry point, export) và hiểu vì sao disassembler hiện những cái tên như `__imp_GetSystemInfo`.
- **Phân tích malware và phòng thủ:** import, section, entropy, timestamp là những dấu hiệu tĩnh đầu tiên mà cả analyst lẫn sản phẩm bảo mật đều nhìn vào.

Đây cũng là nền cơ bản cho hai bài tiếp theo: Windows nạp một file PE như thế nào và phân tích tĩnh một file PE.

Bài này đi qua header, section, Import Table và Export Table. Những phần như resource, relocation, TLS, chữ ký số hay .NET metadata mình chỉ nhắc tên và để dành cho các bài sau.

### Chuẩn bị lab

Mình không muốn chỉ đọc lý thuyết, nên toàn bộ bài dựa trên ba nhóm file:

- **`hello.exe` và `mathlib.dll`:** hai chương trình mẫu lành tính mình tự viết, build bằng MinGW-w64 (GCC) cho x64. Mỗi phần trong code được viết để xuất hiện ở một chỗ quan sát được trong file PE.
- **`notepad.exe`:** build bằng MSVC, có sẵn trên Windows 11, dùng để so sánh hai toolchain.
- **`kernel32.dll`:** dùng để xem forwarder.

Để đọc file, mình viết một script nhỏ tên `pe_parse.py`, chỉ dùng thư viện chuẩn của Python (`struct`). Script in từng trường kèm **file offset tuyệt đối**, nên bạn có thể đối chiếu ngay với hex editor (HxD) hoặc PE-bear.

Toàn bộ mã nguồn nằm trong repo [security-research-lab](https://github.com/0xhowie/security-research-lab/tree/main/windows-internals/pe-file-structure). Để có cùng số liệu với bài, bạn build bằng script đi kèm:

```powershell
cd windows-internals\pe-file-structure
.\samples\build.ps1
python pe_parse.py samples\build\hello.exe
```

> Timestamp, checksum và địa chỉ nạp lúc chạy sẽ khác trên máy bạn, vì chúng phụ thuộc thời điểm build và ASLR. Ngoài ra GNU `ld` còn dựa vào **đường dẫn build** để sắp thứ tự import và chọn `ImageBase` của DLL. Nếu bạn build bằng lệnh khác `build.ps1`, một vài RVA trong Import Table cũng sẽ lệch so với bài.

## 2. Tổng quan file PE

### 2.1 Bố cục

Một file PE được đọc từ trên xuống: vài header nối tiếp nhau, sau đó là các section chứa code và dữ liệu thật.

<figure>
  <a href="/images/posts/pe-file-structure/pe-layout.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pe-layout.svg" width="820" height="600" loading="lazy"
       alt="Sơ đồ bố cục file hello.exe từ offset 0: DOS header, DOS stub, PE signature, File header, Optional header, Data Directories, Section table, các section và overlay." /></a>
  <figcaption>Hình 1. Bố cục file PE theo thứ tự offset (hello.exe). Rich header không xuất hiện vì file được build bằng MinGW.</figcaption>
</figure>

Với `hello.exe`, phần header chiếm `0x400` byte đầu (`SizeOfHeaders`), sau đó là 9 section. File dài 74 050 byte, nhưng khi nạp vào bộ nhớ thì chiếm `0x22000` byte, khoảng 136 KB (`SizeOfImage`). Cuối file còn có một vùng **overlay** khoảng 32 KB, không thuộc section nào. Ở đây overlay là bảng symbol do GCC để lại; với nhiều file khác, overlay thường chứa chữ ký số.

### 2.2 Ba loại địa chỉ

Đây là chỗ mình thấy người mới (và cả mình hồi đầu) hay nhầm nhất. Trong thế giới PE có ba loại địa chỉ:

| Loại | Ý nghĩa | Entry point của `hello.exe` |
|---|---|---|
| File offset | vị trí byte trong file trên disk | `0x880` |
| RVA (Relative Virtual Address) | khoảng cách tính từ **đầu image đã nạp vào bộ nhớ** | `0x1480` |
| VA (Virtual Address) | `ImageBase + RVA` | `0x140001480` (nếu nạp đúng `ImageBase`) |

Có một hiểu lầm khá phổ biến, kể cả trong một số tài liệu: RVA là "offset tính từ đầu file". Điều đó **không đúng**. RVA tính từ base address trong bộ nhớ. RVA chỉ trùng với file offset ở vùng header, hoặc trong trường hợp đặc biệt khi căn lề trên disk và trong bộ nhớ giống nhau.

Hầu hết các trường trong header lưu RVA, vì chúng mô tả image khi đã nạp. Muốn đọc dữ liệu từ file trên disk, ta phải đổi RVA sang file offset:

```
section = section có VirtualAddress <= RVA < VirtualAddress + max(VirtualSize, SizeOfRawData)
offset  = RVA - section.VirtualAddress + section.PointerToRawData
```

Nói cách khác: tìm section chứa RVA, tính xem RVA nằm cách đầu section bao xa, rồi cộng khoảng cách đó vào vị trí của section trên disk.

<figure>
  <a href="/images/posts/pe-file-structure/rva-to-offset.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/rva-to-offset.svg" width="900" height="400" loading="lazy"
       alt="Ví dụ đổi RVA 0xA0A0 của chuỗi g_message sang file offset 0x7AA0 qua section .rdata." /></a>
  <figcaption>Hình 2. Đổi RVA sang file offset: tìm section chứa RVA, lấy khoảng cách trong section rồi cộng PointerToRawData.</figcaption>
</figure>

Thêm một ví dụ: entry point có RVA `0x1480`, nằm trong `.text` (VirtualAddress `0x1000`, PointerToRawData `0x400`), nên file offset là `0x1480 - 0x1000 + 0x400 = 0x880`. Bạn có thể kiểm tra bằng `python pe_parse.py samples\build\hello.exe --rva 0x1480`.

### 2.3 Trên disk khác trong bộ nhớ

Vì sao RVA và file offset lại lệch nhau? Vì section được căn lề theo hai quy tắc khác nhau:

- **`FileAlignment`**: căn lề section **trên disk**. `hello.exe` dùng `0x200` (512 byte), `notepad.exe` dùng `0x1000`.
- **`SectionAlignment`**: căn lề section **trong bộ nhớ**, thường là `0x1000`, đúng bằng một trang nhớ 4 KB. `hello.exe` tự in ra kích thước trang để bạn thấy điều này.

Trên disk thì nên xếp các section sát nhau để tiết kiệm dung lượng. Trong bộ nhớ thì khác: Windows đặt quyền đọc, ghi, thực thi theo từng trang, nên mỗi section phải bắt đầu ở một trang riêng để có quyền riêng.

<figure>
  <a href="/images/posts/pe-file-structure/disk-vs-memory.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/disk-vs-memory.svg" width="860" height="660" loading="lazy"
       alt="Hai cột so sánh các section của hello.exe trên disk và trong bộ nhớ; .bss không có trên disk nhưng chiếm 0x10AF8 byte trong bộ nhớ; overlay không được nạp." /></a>
  <figcaption>Hình 3. Cùng một file, hai cách bố trí. <code>.bss</code> chỉ tồn tại trong bộ nhớ, còn overlay chỉ tồn tại trên disk.</figcaption>
</figure>

Ví dụ rõ nhất là `.bss`. Trong `hello.c` mình khai báo một mảng `g_buffer` 64 KB nhưng không gán giá trị. Lưu 64 KB số 0 vào file là lãng phí, nên linker chỉ ghi lại "cần 0x10AF8 byte". Trên disk `.bss` chiếm **0 byte**; khi nạp, loader cấp vùng nhớ và điền toàn số 0.

## 3. DOS Header, DOS Stub, Rich Header và PE Signature

### 3.1 IMAGE_DOS_HEADER

Mọi file PE đều mở đầu bằng một header 64 byte có từ thời MS-DOS:

```c
typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic;      // 0x00  "MZ" = 0x5A4D
    WORD e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc,
         e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    WORD e_res[4], e_oemid, e_oeminfo, e_res2[10];
    LONG e_lfanew;     // 0x3C  offset của "PE\0\0"
} IMAGE_DOS_HEADER;    // 64 byte
```

Ngày nay chỉ còn hai trường đáng quan tâm:

- **`e_magic`** là hai byte `MZ`, tên viết tắt của Mark Zbikowski, một kỹ sư MS-DOS. Đây là dấu hiệu đầu tiên cho biết file có thể là PE.
- **`e_lfanew`** luôn nằm ở offset **`0x3C`**. Nó chứa file offset của phần header thật sự (PE signature). Khi image đã nạp, giá trị này cũng là RVA, vì vùng header được map nguyên vẹn vào bộ nhớ.

Các trường còn lại chỉ có nghĩa với MS-DOS; Windows loader bỏ qua chúng. Hãy nhìn trực tiếp vào byte:

<figure>
  <a href="/images/posts/pe-file-structure/hex-headers.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/hex-headers.svg" width="900" height="520" loading="lazy"
       alt="Hex dump 0xA0 byte đầu của hello.exe với các trường được tô màu: MZ, e_lfanew, DOS stub, chữ ký PE, File header và Magic của Optional header." /></a>
  <figcaption>Hình 4. 160 byte đầu của hello.exe. Từ <code>e_lfanew</code> (vàng) nhảy tới chữ ký <code>PE\0\0</code> (xanh lá).</figcaption>
</figure>

Tại offset `0x3C` là bốn byte `80 00 00 00`. x86 lưu số theo kiểu **little-endian** (byte thấp đứng trước), nên đọc ngược lại ta được `0x00000080`. Nhảy tới offset `0x80`, ta gặp đúng chữ `PE`. `pe_parse.py` cho cùng kết quả:

<figure>
  <a href="/images/posts/pe-file-structure/term-dos.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-dos.svg" width="698" height="333" loading="lazy"
       alt="Output pe_parse.py --part dos stub cho hello.exe: e_magic MZ, e_lfanew 0x80, DOS stub 64 byte." /></a>
  <figcaption>Hình 5. <code>pe_parse.py</code> đọc DOS header: <code>e_lfanew</code> tại offset <code>0x3C</code> trỏ tới <code>0x80</code>.</figcaption>
</figure>

Mở cùng file bằng HxD, chọn 4 byte tại `0x3C`, khung **Data inspector** đọc ra đúng `128` (tức `0x80`) với chế độ little-endian:

<figure>
  <a href="/images/posts/pe-file-structure/hxd-e-lfanew.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/hxd-e-lfanew.png" width="1264" height="290" loading="lazy"
       alt="HxD mở hello.exe, chọn 4 byte 80 00 00 00 tại offset 0x3C; Data inspector hiển thị Int32 bằng 128." /></a>
  <figcaption>Hình 6. Ảnh chụp HxD: 4 byte tại <code>0x3C</code> là <code>80 00 00 00</code>, Data inspector đọc thành <code>128</code>. Dòng <code>0x80</code> bắt đầu bằng <code>PE</code>.</figcaption>
</figure>

### 3.2 DOS stub

Ngay sau DOS header, từ offset `0x40`, là một **chương trình 16-bit thật**. Nếu ai đó chạy file trên MS-DOS, đoạn này in ra dòng quen thuộc "This program cannot be run in DOS mode." rồi thoát. Dịch các byte đầu ra lệnh:

```
0e          push cs
1f          pop  ds
ba 0e 00    mov  dx, 0x0e     ; địa chỉ chuỗi
b4 09       mov  ah, 9        ; hàm DOS: in chuỗi
cd 21       int  21h
b8 01 4c    mov  ax, 0x4c01   ; hàm DOS: thoát với mã 1
cd 21       int  21h
```

Chuỗi in ra kết thúc bằng ký tự `$`, theo quy ước của hàm DOS số 9. Stub có thể thay bằng tùy chọn linker `/STUB`. Nó không phải là header PE, nhưng parser phải nhảy qua đúng chỗ và cách đúng là dùng `e_lfanew` chứ không đoán.

### 3.3 Rich header

Nếu mở một file build bằng MSVC, bạn sẽ thấy giữa DOS stub và chữ `PE` có thêm một khối dữ liệu lạ, gọi là **Rich header**. Nó kết thúc bằng chữ `Rich`, theo sau là một khóa 4 byte. Phần còn lại đã bị XOR với khóa đó và khi giải mã thì bắt đầu bằng chữ `DanS`.

Nội dung bên trong là danh sách các công cụ MSVC (compiler, linker, assembler, kèm số build) đã tham gia tạo ra file và mỗi công cụ tạo bao nhiêu object.

So sánh hai file trong lab:

- `notepad.exe` có Rich header: chữ `Rich` ở offset `0xE8`, khóa `0xA4531774`, `pe_parse.py` giải mã ra 11 mục. Vì Rich header chen vào nên `e_lfanew` của notepad là `0xF8`.
- `hello.exe` build bằng MinGW thì không có Rich header, nên `e_lfanew` chỉ là `0x80`.

Trong threat intelligence, Rich header được dùng để so sánh môi trường build giữa các mẫu. Nhưng nó không được ký hay kiểm tra, nên hoàn toàn có thể bị làm giả. Hãy xem nó là manh mối chứ không phải bằng chứng.

### 3.4 PE Signature và IMAGE_NT_HEADERS

Tại vị trí `e_lfanew` là bốn byte `50 45 00 00`, tức `PE\0\0`. Ngay sau đó là hai header chính. Windows gom ba thứ này lại trong một struct:

```c
typedef struct _IMAGE_NT_HEADERS64 {
    DWORD                   Signature;      // "PE\0\0"
    IMAGE_FILE_HEADER       FileHeader;     // 20 byte
    IMAGE_OPTIONAL_HEADER64 OptionalHeader; // 240 byte (0xF0)
} IMAGE_NT_HEADERS64;
```

Bản 32-bit chỉ khác ở Optional Header. Một lỗi hay gặp là viết hằng signature thành `0x50450000`. Byte trong file là `50 45 00 00`, nên khi đọc thành DWORD little-endian thì giá trị là **`0x00004550`**, đúng với hằng `IMAGE_NT_SIGNATURE` trong `winnt.h`.

Ba bước kiểm tra này (có `MZ`, `e_lfanew` nằm trong file, có `PE\0\0`) là việc đầu tiên mọi parser làm. Một file "giả PE" thường hỏng ngay ở đây.

## 4. COFF File Header

Ngay sau signature là `IMAGE_FILE_HEADER`, còn gọi là COFF header, dài 20 byte:

```c
typedef struct _IMAGE_FILE_HEADER {
    WORD  Machine;              // +0x00
    WORD  NumberOfSections;     // +0x02
    DWORD TimeDateStamp;        // +0x04
    DWORD PointerToSymbolTable; // +0x08
    DWORD NumberOfSymbols;      // +0x0C
    WORD  SizeOfOptionalHeader; // +0x10
    WORD  Characteristics;      // +0x12
} IMAGE_FILE_HEADER;            // 20 byte
```

Đây là 20 byte của `hello.exe` tại offset `0x84`: `6486 0900 396c 1e6b 00a2 0000 cc05 0000 f000 2602`. Đặt cạnh `notepad.exe`:

| Trường | `hello.exe` | `notepad.exe` | Ghi chú |
|---|---|---|---|
| Machine | `0x8664` (AMD64) | `0x8664` | x86 là `0x14C`, ARM64 là `0xAA64` |
| NumberOfSections | 9 | 8 | |
| TimeDateStamp | `0x6B1E6C39` (đúng thời điểm build) | `0x5B9DF104` | notepad dùng **reproducible build**: đây là hash, không phải thời gian |
| PointerToSymbolTable | `0xA200` | 0 | MinGW giữ bảng symbol nếu không build với `-s` |
| NumberOfSymbols | 1484 | 0 | nhờ vậy `objdump` thấy được tên `main`, `g_counter` |
| SizeOfOptionalHeader | `0xF0` | `0xF0` | `0xE0` với file 32-bit |
| Characteristics | `0x0226` | `0x0022` | `mathlib.dll` là `0x2226`: thêm bit `DLL` (`0x2000`) |

Ba điểm mình muốn nhấn mạnh:

**`TimeDateStamp` không đáng tin tuyệt đối.** Với `hello.exe`, nó đúng là thời điểm mình build. Với `notepad.exe`, giá trị `0x5B9DF104` nếu đọc như thời gian sẽ ra năm 2018, trong khi file đến từ Windows 11. Đó là vì Microsoft build với tùy chọn `/Brepro`: trường này chứa một hash để file build lại luôn giống hệt nhau. Ngoài ra, ai cũng có thể sửa trường này bằng hex editor. Khi cần dùng timestamp làm bằng chứng, hãy đối chiếu với nguồn khác như debug directory hay chữ ký số.

**`SizeOfOptionalHeader` là cách đúng để tìm Section Table.** Section Table nằm ngay sau Optional Header và kích thước Optional Header được ghi ở đây. Nhiều đoạn code mẫu lại cộng `sizeof(IMAGE_NT_HEADERS)`. Cách đó ngầm giả định Optional Header có đủ 16 Data Directory và sẽ đọc sai với file khác chuẩn. Trong C, hãy dùng macro `IMAGE_FIRST_SECTION(nt)`, vốn được tính theo `SizeOfOptionalHeader`.

**Bảng symbol giúp người mới, nhưng đừng trông chờ vào nó.** `hello.exe` còn 1484 symbol, nên disassembler hiện đủ tên hàm. Bản release thường bị strip và malware thì gần như luôn bị strip.

## 5. Optional Header

Tên gọi "optional" dễ gây hiểu lầm: header này chỉ vắng mặt ở object file (`.obj`). Với file thực thi, nó bắt buộc và chứa phần lớn thông tin loader cần.

Optional Header có hai biến thể, phân biệt bằng trường đầu tiên `Magic`:

- `0x10B`: **PE32** (32-bit);
- `0x20B`: **PE32+** (64-bit).

PE32+ bỏ trường `BaseOfData` và nới `ImageBase` cùng bốn trường stack/heap lên 8 byte. Tổng cộng PE32+ dài 240 byte, PE32 dài 224 byte.

Một cái bẫy khi viết parser bằng C là kiểm tra `Magic` với macro `IMAGE_NT_OPTIONAL_HDR_MAGIC`. Macro này mang giá trị theo kiến trúc **lúc biên dịch parser**: parser build 64-bit sẽ từ chối mọi file 32-bit. Cách đúng là đọc `Magic` trước rồi chọn struct tương ứng, như `pe_parse.py` làm. Nhờ vậy script đọc được cả `C:\Windows\SysWOW64\kernel32.dll` (bản 32-bit).

Optional Header có khoảng 30 trường. Thay vì liệt kê khô khan, mình gom chúng theo câu hỏi mà loader cần trả lời:

| Nhóm | Trường | `hello.exe` | `notepad.exe` | Ý nghĩa |
|---|---|---|---|---|
| Chạy từ đâu | AddressOfEntryPoint | `0x1480` | `0x19C0` | xem giải thích bên dưới |
| Nạp vào đâu | ImageBase | `0x140000000` | `0x140000000` | mặc định của exe x64 |
| | Base lúc chạy | ví dụ `0x7FF77C5B0000` | | do ASLR, đổi sau mỗi lần khởi động máy |
| Bố trí | SectionAlignment / FileAlignment | `0x1000` / `0x200` | `0x1000` / `0x1000` | mục 2.3 |
| | SizeOfImage / SizeOfHeaders | `0x22000` / `0x400` | `0x5A000` / `0x1000` | |
| | SizeOfUninitializedData | `0x10C00` | 0 | chính là `.bss` chứa `g_buffer` |
| Môi trường | Subsystem | 3 (console) | 2 (GUI) | quyết định có mở cửa sổ console hay không |
| | SubsystemVersion | 5.2 | 10.0 | phiên bản Windows tối thiểu |
| | Linker version | 2.47 (GNU ld) | 14.38 (MSVC) | dấu vết của toolchain |
| Bảo mật | DllCharacteristics | `0x0160` | `0xC160` | bảng bên dưới |
| Khác | CheckSum | `0x17E89` | `0x5AF26` | bắt buộc đúng với driver; exe thông thường không bị kiểm |
| | Stack reserve / commit | 2 MB / 4 KB | 512 KB / 68 KB | |

**Entry point không phải `main`.** `main` của `hello.exe` nằm ở RVA `0x14D0`, còn `AddressOfEntryPoint` là `0x1480`. Bảng symbol cho biết `0x1480` là `mainCRTStartup`: code khởi động của C runtime. Nó chuẩn bị môi trường (tham số dòng lệnh, biến toàn cục, heap…) rồi mới gọi `main`. Lần đầu mở file trong disassembler mà nhảy thẳng tới entry point, bạn sẽ thấy code CRT chứ chưa phải code mình viết. DLL cũng tương tự: entry point của `mathlib.dll` (RVA `0x1320`) là code CRT, sau đó mới gọi `DllMain`.

**ImageBase chỉ là địa chỉ ưu tiên.** Exe x64 mặc định muốn nạp ở `0x140000000`. Với ASLR, Windows chọn một địa chỉ ngẫu nhiên. `hello.exe` dùng `GetModuleHandleA(NULL)` để in ra địa chỉ thật; trên máy mình nó là `0x7FF77C5B0000`, trên máy bạn sẽ khác. Còn `mathlib.dll` có `ImageBase` là `0x328D80000`: GNU `ld` tự tính địa chỉ này từ tên file, để các DLL khác nhau ít đụng nhau hơn.

**DllCharacteristics là các cờ bảo mật** mà file "xin" hệ điều hành bật:

| Cờ | Giá trị | Ý nghĩa | hello | notepad |
|---|---|---|---|---|
| HIGH_ENTROPY_VA | `0x0020` | ASLR 64-bit dùng không gian địa chỉ lớn | ✓ | ✓ |
| DYNAMIC_BASE | `0x0040` | cho phép ASLR (cần có `.reloc`) | ✓ | ✓ |
| NX_COMPAT | `0x0100` | tương thích DEP: không thực thi vùng dữ liệu | ✓ | ✓ |
| GUARD_CF | `0x4000` | Control Flow Guard | ✗ | ✓ |
| TERMINAL_SERVER_AWARE | `0x8000` | | ✗ | ✓ |

Đây là "lời xin" chứ không phải bản thân cơ chế: DEP và ASLR do hệ điều hành thực thi. Nếu file không có `DYNAMIC_BASE`, loader sẽ cố nạp đúng `ImageBase`. Mục 9 có bài tập để bạn tự kiểm chứng điều này.

## 6. Data Directories

Phần cuối của Optional Header là một mảng 16 phần tử, mỗi phần tử là một cặp (vị trí, kích thước):

```c
typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;   // RVA (riêng mục SECURITY là file offset)
    DWORD Size;
} IMAGE_DATA_DIRECTORY;
```

Mảng này là **mục lục** của file: Import Table ở đâu, Export Table ở đâu, resource ở đâu… Loader và mọi parser tra mục lục này, chứ không tìm theo tên section. Lý do sẽ rõ khi nhìn vào notepad:

<figure>
  <a href="/images/posts/pe-file-structure/term-dirs-notepad.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-dirs-notepad.svg" width="589" height="428" loading="lazy"
       alt="Output pe_parse.py --part dirs cho notepad.exe: 16 Data Directory, tô sáng Import, Load Config, IAT, Delay Import." /></a>
  <figcaption>Hình 7. Data Directories của <code>notepad.exe</code>. Import, IAT, Load Config và Delay Import đều nằm trong <code>.rdata</code>, nên không thể tìm chúng theo tên section.</figcaption>
</figure>

PE-bear hiển thị cùng bảng này ở tab **Optional Hdr**:

<figure>
  <a href="/images/posts/pe-file-structure/pebear-dirs-notepad.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pebear-dirs-notepad.png" width="852" height="565" loading="lazy"
       alt="PE-bear mở notepad.exe, tab Optional Hdr, phần Data Directory với địa chỉ và kích thước 16 mục." /></a>
  <figcaption>Hình 8. Ảnh chụp PE-bear: Data Directory của <code>notepad.exe</code>, khớp với output của <code>pe_parse.py</code> ở hình trên.</figcaption>
</figure>

Ở `hello.exe`, Import Table nằm trong section `.idata` (kiểu của MinGW). Ở `notepad.exe`, MSVC đặt nó trong `.rdata`, chung với Load Config và Delay Import. Tên section chỉ là quy ước; vị trí thật luôn đọc từ Data Directory.

Ý nghĩa của các mục hay gặp:

| # | Tên | `hello.exe` | `notepad.exe` | Ghi chú |
|---|---|---|---|---|
| 0 | EXPORT | – | – | exe thường không export; `mathlib.dll` thì có |
| 1 | IMPORT | `.idata` | `.rdata` | mục 8.1 |
| 2 | RESOURCE | `.rsrc` (`0x320` byte) | `.rsrc` (`0x1E1D0` byte) | `hello.exe` chỉ có manifest; notepad có icon, menu, chuỗi |
| 3 | EXCEPTION | `.pdata` | `.pdata` | thông tin unwind, bắt buộc để xử lý exception trên x64 |
| 4 | SECURITY | – | – | **ngoại lệ**: giá trị là file offset, xem bên dưới |
| 5 | BASERELOC | `.reloc` | `.reloc` | dùng khi không nạp được ở `ImageBase` |
| 6 | DEBUG | – | ✓ | chứa đường dẫn file PDB |
| 9 | TLS | – | – | TLS callback chạy **trước** entry point |
| 10 | LOAD_CONFIG | – | ✓ | chứa bảng CFG, đi cùng cờ `GUARD_CF` |
| 12 | IAT | `0x1F1F8` | `0x298D8` | toàn bộ vùng IAT, nơi loader sẽ ghi địa chỉ |
| 13 | DELAY_IMPORT | – | ✓ | DLL chỉ được nạp khi hàm được gọi lần đầu |
| 14 | COM_DESCRIPTOR | – | – | khác 0 nghĩa là file .NET |

Mục **SECURITY** là ngoại lệ duy nhất: giá trị của nó là **file offset**, không phải RVA. Chữ ký Authenticode nằm ở overlay cuối file và không được nạp vào bộ nhớ, nên không có RVA. `notepad.exe` không có mục này vì file hệ thống của Windows được ký qua catalog riêng chứ không nhúng chữ ký vào file.

Mục **DEBUG** thường chứa đường dẫn đầy đủ tới file `.pdb` trên máy build, kiểu `C:\Users\<tên>\...`. Đây là một manh mối phổ biến khi phân tích malware và cũng là thứ bạn nên che đi khi chia sẻ ảnh chụp file của chính mình.

Một số tài liệu nói Export Directory và Import Descriptor là cấu trúc "undocumented". Điều đó không đúng: tài liệu [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) của Microsoft mô tả cả hai.

## 7. Section Table

Ngay sau Optional Header là Section Table: mỗi section một mục `IMAGE_SECTION_HEADER` dài 40 byte.

```c
typedef struct _IMAGE_SECTION_HEADER {
    BYTE  Name[8];                 // không bắt buộc kết thúc bằng '\0'
    union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
    DWORD VirtualAddress;          // RVA
    DWORD SizeOfRawData;           // bội số của FileAlignment
    DWORD PointerToRawData;        // file offset
    DWORD PointerToRelocations, PointerToLinenumbers;   // 0 với image
    WORD  NumberOfRelocations, NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER;            // 40 byte
```

Mỗi mục trả lời ba câu hỏi: section nằm ở đâu trên disk (`PointerToRawData`, `SizeOfRawData`), nằm ở đâu trong bộ nhớ (`VirtualAddress`, `VirtualSize`) và được phép làm gì (`Characteristics`).

<figure>
  <a href="/images/posts/pe-file-structure/term-sections.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-sections.svg" width="916" height="333" loading="lazy"
       alt="Output pe_parse.py --part sections cho hello.exe: 9 section; .bss có VirtSize 0x10af8 và RawSize 0; overlay 32 578 byte." /></a>
  <figcaption>Hình 9. Section Table của <code>hello.exe</code>: <code>.bss</code> có RawSize 0 nhưng VirtSize <code>0x10af8</code>; phần cuối file là overlay.</figcaption>
</figure>

Trong PE-bear, tab **Section Hdrs** cho cùng kết quả. Mở rộng dòng `.bss` sẽ thấy nó được map thành vùng `11000` byte với quyền `rw-`:

<figure>
  <a href="/images/posts/pe-file-structure/pebear-sections.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pebear-sections.png" width="905" height="230" loading="lazy"
       alt="PE-bear mở hello.exe, tab Section Hdrs: dòng .bss có Raw size 0, Virtual size 10AF8, mapped 11000 rw-." /></a>
  <figcaption>Hình 10. Ảnh chụp PE-bear: <code>.bss</code> có Raw size <code>0</code> nhưng Virtual size <code>10AF8</code>, được map thành <code>0x11000</code> byte (làm tròn lên theo SectionAlignment).</figcaption>
</figure>

Mình đặt ba biến trong `hello.c` để mỗi biến rơi vào một section khác nhau:

| Trong code | Section | Quyền | Vị trí |
|---|---|---|---|
| `main` và các hàm | `.text` | R-X | `main` ở RVA `0x14D0` |
| `int g_counter = 42;` | `.data` | RW- | đầu section, RVA `0x9000` |
| `static const char g_message[] = "Hello from the PE lab!";` | `.rdata` | R-- | RVA `0xA0A0`, file offset `0x7AA0` |
| `static char g_buffer[64 * 1024];` | `.bss` | RW- | RVA `0xE000`, **không có trên disk** |

Hằng số nằm trong `.rdata` (chỉ đọc), biến có giá trị ban đầu nằm trong `.data` (đọc và ghi), biến chưa khởi tạo nằm trong `.bss`. Bạn có thể mở HxD, nhảy tới offset `0x7AA0` và thấy chuỗi "Hello from the PE lab!".

<figure>
  <a href="/images/posts/pe-file-structure/hxd-g-message.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/hxd-g-message.png" width="780" height="275" loading="lazy"
       alt="HxD mở hello.exe tại offset 0x7AA0, chuỗi Hello from the PE lab! được chọn." /></a>
  <figcaption>Hình 11. Ảnh chụp HxD: chuỗi <code>g_message</code> tại file offset <code>0x7AA0</code>, đúng như kết quả đổi RVA <code>0xA0A0</code>.</figcaption>
</figure>

Các bit trong `Characteristics` được loader đổi thành quyền của trang nhớ khi map section:

| Cờ | Giá trị | Ý nghĩa |
|---|---|---|
| CODE | `0x00000020` | chứa code |
| INITIALIZED_DATA | `0x00000040` | chứa dữ liệu có giá trị ban đầu |
| UNINITIALIZED_DATA | `0x00000080` | dữ liệu chưa khởi tạo (như `.bss`) |
| EXECUTE | `0x20000000` | được thực thi |
| READ | `0x40000000` | được đọc |
| WRITE | `0x80000000` | được ghi |

Tên section chỉ là quy ước; loader không quan tâm. notepad có một section tên `fothk` chứa code và một section `.didat` chứa IAT của delay import. Malware có thể đặt tên section tùy ý, hoặc mượn tên quen thuộc để trông vô hại.

### Những dấu hiệu đáng chú ý

Khi phân tích tĩnh, Section Table là nơi sớm nhất có thể thấy điều bất thường. Vài dấu hiệu mình thường để ý:

- **Section vừa ghi vừa thực thi (W + X).** Chương trình bình thường tách code (R-X) khỏi dữ liệu (RW-). Một vùng vừa ghi được vừa chạy được thường xuất hiện khi chương trình tự giải nén hoặc tự sửa code của mình.
- **Entry point không nằm trong section code thông thường.**
- **Entropy gần 8.0.** Entropy đo mức "ngẫu nhiên" của dữ liệu, từ 0 đến 8 bit mỗi byte. Code bình thường quanh 6 (`.text` của `hello.exe` là 6.24, của notepad khoảng 6.28); dữ liệu nén hoặc mã hóa thì sát 8.
- **`SizeOfRawData` bằng 0 nhưng `VirtualSize` rất lớn, ở một section có quyền thực thi.** Với `.bss` thì điều này bình thường; với section code thì nghĩa là code sẽ được ghi vào lúc chạy.
- Tên section lạ hoặc rỗng, số section bất thường.

Không dấu hiệu nào tự nó chứng minh file độc hại; trình bảo vệ phần mềm hợp pháp cũng làm những việc tương tự. Mình sẽ nói kỹ cách đánh giá ở bài về phân tích tĩnh.

## 8. Import Table và Export Table

### 8.1 Import Table

Hãy bắt đầu từ vấn đề. `hello.exe` gọi `GetSystemInfo` trong `kernel32.dll`. Lúc build, linker không thể biết hàm này sẽ nằm ở địa chỉ nào: mỗi phiên bản Windows một khác và ASLR còn đổi địa chỉ của DLL mỗi lần khởi động máy.

Giải pháp là **gọi gián tiếp**. Code không gọi thẳng tới hàm, mà đọc địa chỉ từ một ô nhớ rồi nhảy tới đó. Các ô nhớ ấy tạo thành **Import Address Table (IAT)**. Lúc nạp chương trình, loader tìm địa chỉ thật của từng hàm rồi ghi vào IAT. Import Table là phần mô tả để loader biết cần điền những gì.

Data Directory số 1 trỏ tới một mảng `IMAGE_IMPORT_DESCRIPTOR`, mỗi DLL một phần tử, kết thúc bằng một phần tử toàn số 0:

```c
typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    union { DWORD Characteristics; DWORD OriginalFirstThunk; }; // RVA của ILT
    DWORD TimeDateStamp;   // 0, hoặc -1 nếu là bound import
    DWORD ForwarderChain;
    DWORD Name;            // RVA tới tên DLL, vd. "KERNEL32.dll"
    DWORD FirstThunk;      // RVA của IAT
} IMAGE_IMPORT_DESCRIPTOR;  // 20 byte

typedef struct _IMAGE_IMPORT_BY_NAME {
    WORD Hint;             // vị trí đoán trước trong bảng tên export của DLL đích
    CHAR Name[1];          // tên hàm, kết thúc bằng '\0'
} IMAGE_IMPORT_BY_NAME;
```

Mỗi descriptor trỏ tới hai mảng song song:

- **ILT (Import Lookup Table)**, có khi gọi là INT, qua `OriginalFirstThunk`: danh sách hàm cần import.
- **IAT (Import Address Table)**, qua `FirstThunk`: nơi loader ghi địa chỉ thật.

Mỗi phần tử (gọi là thunk) dài 8 byte trên x64. Nếu bit cao nhất bật, hàm được import bằng **số thứ tự (ordinal)**. Nếu không, giá trị là RVA trỏ tới một `IMAGE_IMPORT_BY_NAME` chứa tên hàm.

<figure>
  <a href="/images/posts/pe-file-structure/import-table.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/import-table.svg" width="900" height="600" loading="lazy"
       alt="Sơ đồ import của hello.exe tới mathlib.dll: descriptor trỏ tới ILT, tên DLL và IAT; ILT trỏ tới hint/name add và multiply; IAT sau khi nạp chứa địa chỉ thật." /></a>
  <figcaption>Hình 12. Import Table với giá trị thật của descriptor <code>mathlib.dll</code>. Trên disk ILT và IAT giống nhau; sau khi nạp, loader ghi đè IAT bằng địa chỉ thật, còn ILT giữ nguyên.</figcaption>
</figure>

Điểm thú vị là **trên disk, ILT và IAT chứa cùng nội dung**: đều trỏ tới tên hàm. Khi nạp, loader đọc tên từ ILT, tìm địa chỉ hàm trong DLL, rồi ghi đè vào IAT. Sau bước này IAT chứa địa chỉ thật, còn ILT vẫn giữ tên để tra lại khi cần.

`hello.exe` import 50 hàm từ 3 DLL:

<figure>
  <a href="/images/posts/pe-file-structure/term-imports.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-imports.svg" width="669" height="428" loading="lazy"
       alt="Output pe_parse.py --part imports cho hello.exe: mathlib.dll, KERNEL32.dll, msvcrt.dll với ILT, Name, IAT và các hàm." /></a>
  <figcaption>Hình 13. Import Table của <code>hello.exe</code>: 3 descriptor, mỗi descriptor có ILT, tên DLL và IAT riêng.</figcaption>
</figure>

Đối chiếu với tab **Imports** của PE-bear. Cột *Call via* chính là địa chỉ ô IAT mà code sẽ đọc:

<figure>
  <a href="/images/posts/pe-file-structure/pebear-imports.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pebear-imports.png" width="1062" height="201" loading="lazy"
       alt="PE-bear mở hello.exe, tab Imports: ba descriptor mathlib.dll, KERNEL32.dll, msvcrt.dll; mathlib.dll có add và multiply." /></a>
  <figcaption>Hình 14. Ảnh chụp PE-bear: Import Table của <code>hello.exe</code>. <code>add</code> và <code>multiply</code> được gọi qua ô IAT <code>1F1F8</code> và <code>1F200</code>.</figcaption>
</figure>

Descriptor đầu tiên là `mathlib.dll` (ILT `0x1F050`, IAT `0x1F1F8`), tiếp theo là `KERNEL32.dll` (IAT `0x1F210`) và `msvcrt.dll` (IAT `0x1F290`). Hai hàm `add` và `multiply` có hint 0 và 1, khớp đúng vị trí tên của chúng trong Export Table của `mathlib.dll`. Hint giúp loader thử đúng chỗ trước, khỏi phải tìm.

Còn code dùng IAT thế nào? Đây là hai lời gọi trong `main`, lấy từ `objdump -d`:

```
1400014e1:  ff 15 59 dd 01 00   call *0x1dd59(%rip)   # 14001f240 <__imp_GetSystemInfo>
1400014ff:  ff 15 fb dc 01 00   call *0x1dcfb(%rip)   # 14001f200 <__imp_multiply>
```

Dấu `*` nghĩa là gọi gián tiếp: CPU đọc 8 byte tại địa chỉ đích, rồi nhảy tới giá trị vừa đọc. Ô `0x1F240` là phần tử thứ 7 trong IAT của KERNEL32 (bắt đầu từ `0x1F210`); ô `0x1F200` là phần tử thứ 2 trong IAT của `mathlib.dll`. Chỉ cần loader điền đúng IAT, mọi lời gọi trong chương trình đều đúng mà không phải sửa code.

**Import phản ánh cả runtime, không chỉ code mình viết.** Trong `hello.c` mình chỉ gọi đúng hai hàm của kernel32 là `GetSystemInfo` và `GetModuleHandleA`, nhưng file lại import tới 15 hàm, trong đó có `VirtualProtect`, `VirtualQuery`, `Sleep`, `SetUnhandledExceptionFilter`. Những hàm này đến từ code khởi động của CRT MinGW. Bài học khi phân tích: đừng kết luận về hành vi chỉ từ một API riêng lẻ trong danh sách import.

Dù vậy, Import Table vẫn là một trong những nguồn thông tin tĩnh giá trị nhất:

- Danh sách import phác họa khả năng của chương trình: nhóm API đọc ghi file đi kèm mã hóa, nhóm API mạng, nhóm API thao tác process khác… Sản phẩm bảo mật cũng dùng nó làm tín hiệu.
- Ngược lại, một file gần như **không import gì** ngoài `LoadLibrary` và `GetProcAddress` cũng là tín hiệu: nó tự tìm hàm lúc chạy, nên Import Table không cho biết gì. Đây là chủ đề của một bài sau.

Có ba cách một chương trình dùng hàm trong DLL:

- **Load-time linking:** qua Import Table, như `hello.exe` dùng `mathlib.dll`. DLL được nạp ngay khi chương trình khởi động.
- **Run-time linking:** tự gọi `LoadLibrary` rồi `GetProcAddress`. Cách này không để lại dấu vết gì trong Import Table.
- **Delay-load:** nằm giữa hai cách trên. Hàm được khai báo trong Delay Import Directory, nhưng DLL chỉ được nạp khi hàm được gọi lần đầu. notepad dùng cách này.

Loader điền IAT cụ thể ra sao, gặp forwarder hay API Set thì xử lý thế nào, mình sẽ viết trong bài tiếp theo.

### 8.2 Export Table

Phía bên kia của import là export: DLL công bố những hàm nó cho phép module khác dùng. Data Directory số 0 trỏ tới `IMAGE_EXPORT_DIRECTORY`:

```c
typedef struct _IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics, TimeDateStamp;
    WORD  MajorVersion, MinorVersion;
    DWORD Name;                  // RVA tên module
    DWORD Base;                  // ordinal của phần tử đầu tiên trong EAT
    DWORD NumberOfFunctions;     // số ô trong EAT (kể cả ô trống)
    DWORD NumberOfNames;
    DWORD AddressOfFunctions;    // EAT:  DWORD[NumberOfFunctions], RVA của hàm
    DWORD AddressOfNames;        // DWORD[NumberOfNames], RVA của tên, sắp xếp A→Z
    DWORD AddressOfNameOrdinals; // WORD[NumberOfNames], chỉ số vào EAT
} IMAGE_EXPORT_DIRECTORY;
```

Cấu trúc này gồm ba mảng phối hợp với nhau. Cách dễ hiểu nhất là đi theo một lần tra cứu cụ thể:

<figure>
  <a href="/images/posts/pe-file-structure/export-table.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/export-table.svg" width="900" height="560" loading="lazy"
       alt="Sơ đồ Export Table của mathlib.dll: AddressOfNames, AddressOfNameOrdinals và AddressOfFunctions; ô thứ 5 là secret_square, chỉ export bằng ordinal." /></a>
  <figcaption>Hình 15. Export Table của <code>mathlib.dll</code>: tên → chỉ số → RVA. Ô [4] chỉ export bằng ordinal, nên không có tên nào trỏ tới.</figcaption>
</figure>

Để tìm địa chỉ của `multiply`:

1. Tìm `"multiply"` trong `AddressOfNames`. Mảng này được sắp xếp theo thứ tự chữ cái nên có thể tìm nhị phân và đó cũng là lý do hint ở phía import có ích. Ta được vị trí `i = 1`.
2. Đọc `AddressOfNameOrdinals[1]`, được `1`. Đây là **chỉ số vào EAT, chưa phải ordinal**.
3. Đọc `AddressOfFunctions[1]`, được RVA `0x1434`. Địa chỉ hàm là base của DLL cộng `0x1434`.
4. Ordinal "công khai" của hàm là `Base + chỉ số = 1 + 1 = 2`.

Lẫn lộn giữa chỉ số và ordinal ở bước 2 là lỗi rất hay gặp khi tự viết code duyệt Export Table. Hàm `GetProcAddress` về bản chất làm đúng quá trình tra cứu này. Nhiều công cụ phân tích (và cả malware) tự duyệt Export Table của DLL đã nạp thay vì gọi `GetProcAddress`; mình sẽ quay lại chuyện này ở một bài sau.

`mathlib.dll` có `Base = 1`, `NumberOfFunctions = 5` nhưng `NumberOfNames = 2`. Lý do nằm trong file `mathlib.def`:

```
EXPORTS
    add             @1
    multiply        @2
    secret_square   @5 NONAME
```

`secret_square` được gán ordinal 5 với từ khóa `NONAME`: nó có mặt trong EAT nhưng không có tên. Muốn gọi hàm này, chương trình khác phải dùng ordinal. Vì ordinal nhảy từ 2 lên 5, EAT có hai ô trống ở giữa, nên `NumberOfFunctions` là 5 dù chỉ có 3 hàm thật. Export chỉ bằng ordinal là cách đơn giản để một hàm không lộ tên khi người khác liệt kê export.

Trong PE-bear, tab **Exports** của `mathlib.dll` hiện đủ 5 ô của EAT. Ordinal 3 và 4 trống, ordinal 5 có địa chỉ nhưng không có tên:

<figure>
  <a href="/images/posts/pe-file-structure/pebear-exports-mathlib.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pebear-exports-mathlib.png" width="682" height="432" loading="lazy"
       alt="PE-bear mở mathlib.dll, tab Exports: Base 1, NumberOfFunctions 5, NumberOfNames 2; ordinal 1 add, 2 multiply, 3 và 4 trống, 5 không tên." /></a>
  <figcaption>Hình 16. Ảnh chụp PE-bear: Export Table của <code>mathlib.dll</code>. Ordinal 5 (<code>secret_square</code>) có RVA <code>143A</code> nhưng không có tên.</figcaption>
</figure>

**Forwarder** là trường hợp đặc biệt cuối cùng. Thông thường mỗi ô trong EAT chứa RVA của code. Nhưng nếu RVA đó trỏ **vào chính vùng Export Directory**, thì nó không phải code mà là một chuỗi dạng `"DLL.Hàm"`. Nghĩa là: hàm này thật ra nằm ở DLL khác, hãy tìm ở đó.

<figure>
  <a href="/images/posts/pe-file-structure/term-forwarders.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-forwarders.svg" width="916" height="352" loading="lazy"
       alt="Output pe_parse.py --part exports cho kernel32.dll: 1698 hàm, 211 forwarder; ví dụ AcquireSRWLockExclusive forward tới NTDLL.RtlAcquireSRWLockExclusive." /></a>
  <figcaption>Hình 17. Một phần Export Table của <code>kernel32.dll</code>: 211/1698 export là forwarder, phần lớn trỏ sang <code>NTDLL</code> và <code>kernelbase</code>.</figcaption>
</figure>

Thú vị là nếu mở `kernel32.dll` bằng PE-bear 0.7.2, cột **Forwarder** lại để trống. Ta vẫn nhận ra forwarder bằng đúng quy tắc ở trên. Export Directory của `kernel32.dll` có RVA `0xA6B00` và dài `0xED8C`, tức trải từ `0xA6B00` đến `0xB588C`. `AcquireSRWLockExclusive` (`AADA1`), `AcquireSRWLockShared` (`AADD7`) và `AddDllDirectory` (`AAE82`) đều có Function RVA nằm trong vùng này, nên chúng là chuỗi forwarder chứ không phải code. Còn `ActivateActCtx` (`37D50`) nằm ngoài vùng, là code thật. Muốn tận mắt thấy chuỗi đó, mở `kernel32.dll` bằng HxD và nhảy tới offset `0xAADA1`: ở file này offset trùng với RVA, và tại đó là chuỗi `NTDLL.RtlAcquireSRWLockExclusive`.

<figure>
  <a href="/images/posts/pe-file-structure/pebear-kernel32-exports.png" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pebear-kernel32-exports.png" width="1042" height="500" loading="lazy"
       alt="PE-bear mở kernel32.dll, tab Exports: Export Directory với 0x6A2 hàm; AcquireSRWLockExclusive có Function RVA AADA1, ActivateActCtx có RVA 37D50; cột Forwarder để trống." /></a>
  <figcaption>Hình 18. Ảnh chụp PE-bear: Export Table của <code>kernel32.dll</code>. Cột Forwarder trống, nhưng các RVA <code>AADA1</code>, <code>AADD7</code>, <code>AAE82</code> nằm trong vùng Export Directory nên là forwarder. Trường TimeDateStamp được PE-bear gọi là <em>ReproChecksum</em>, vì file được build reproducible.</figcaption>
</figure>

Trên máy mình, `kernel32.dll` có 1698 export, trong đó 211 là forwarder. Ví dụ `AcquireSRWLockExclusive` thực chất là `NTDLL.RtlAcquireSRWLockExclusive`. Có cả những forwarder trỏ tới cái tên lạ như `api-ms-win-core-libraryloader-l1-1-0.AddDllDirectory`. Đó là **API Set**, một tầng chuyển hướng của Windows mà mình sẽ giải thích ở bài về loader. Nhờ forwarder, Microsoft có thể chuyển phần cài đặt sang DLL khác (như `kernelbase.dll`) mà chương trình cũ vẫn chạy bình thường.

## 9. Phân tích thực tế

Ghép tất cả lại, đây là quy trình 5 bước mình dùng mỗi khi gặp một file PE lạ, áp dụng cho `hello.exe`:

1. **Có phải PE không?** Có `MZ`, `e_lfanew = 0x80`, có `PE\0\0`. Không có Rich header, nên đây không phải file build bằng MSVC.
2. **COFF header:** AMD64, 9 section, timestamp hợp lý, còn nguyên bảng symbol.
3. **Optional header:** PE32+, ứng dụng console, entry point `0x1480` nằm trong `.text`. Có ASLR và DEP, không có CFG.
4. **Section:** quyền hợp lý (không có section W + X), `.bss` 64 KB chỉ tồn tại trong bộ nhớ, entropy bình thường.
5. **Import và Export:** 3 DLL, 50 hàm, phần lớn đến từ CRT. Không export gì.

Kết luận: một chương trình console bình thường, build bằng MinGW, không có dấu hiệu bất thường. Với một mẫu thật, mỗi bước trên có thể lộ ra điều đáng ngờ và đó là điểm bắt đầu của phân tích tĩnh.

`pe_parse.py` cũng làm được phép đổi RVA ở mục 2.2:

<figure>
  <a href="/images/posts/pe-file-structure/term-coff-rva.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-coff-rva.svg" width="974" height="390" loading="lazy"
       alt="Output pe_parse.py cho hello.exe: COFF header (AMD64, 9 section, SizeOfOptionalHeader 0xF0) và đổi RVA 0xA0A0 sang file offset 0x7AA0." /></a>
  <figcaption>Hình 19. COFF header của <code>hello.exe</code> và phép đổi RVA của <code>g_message</code> sang file offset.</figcaption>
</figure>

### Bài tập

Nếu bạn đã build được lab, đây là vài thí nghiệm nhỏ để tự kiểm chứng những gì vừa đọc. Mình đã chạy thử từng cái:

- **Đổi địa chỉ bằng tay.** Tính file offset của entry point và của `g_message` theo công thức ở mục 2.2, rồi so với `pe_parse.py --rva`.
- **Quan sát ASLR.** Chạy `hello.exe` vài lần, rồi khởi động lại máy và chạy tiếp. So base address in ra với `ImageBase`. Địa chỉ của exe thường giữ nguyên tới lần khởi động sau.
- **Strip symbol.** Trong thư mục `samples`, build lại với `-s`:

  ```powershell
  gcc -O1 -s -o build\hello_s.exe hello.c -Lbuild -lmathlib
  ```

  File giảm từ 74 050 xuống 41 472 byte, `PointerToSymbolTable` và `NumberOfSymbols` về 0, overlay biến mất và `objdump -d` không còn hiện tên `main`.
- **Tắt ASLR.** Build lại với `-Wl,--disable-dynamicbase`. `DllCharacteristics` chỉ còn `0x0100` (`NX_COMPAT`) và lần nào chạy chương trình cũng được nạp đúng `0x0000000140000000`.
- **So sánh hai toolchain.** Chạy `pe_parse.py` trên `hello.exe` và `C:\Windows\System32\notepad.exe`, đối chiếu theo các bảng ở mục 4 và 5.
- **Tìm forwarder.**

  ```powershell
  python pe_parse.py C:\Windows\System32\kernel32.dll --part exports --limit 0 | findstr NTDLL
  ```

### Về `pe_parse.py`

Mình tự viết parser bằng `struct` vì mục đích là học: mỗi trường được đọc ở một offset cụ thể, nên đọc code là thấy đúng cấu trúc trong bài. Khi phân tích thật, bạn nên dùng thư viện trưởng thành như [pefile](https://github.com/erocarrera/pefile) hoặc [LIEF](https://lief.re/).

Dù là script học tập, nó vẫn kiểm tra biên ở mọi chỗ đọc: `e_lfanew` phải nằm trong file, RVA phải ánh xạ được ra file offset, chuỗi phải nằm trong file. Lý do là file dị dạng, cố tình sửa header để làm parser đọc sai hoặc crash, chính là thứ bạn sẽ gặp khi phân tích malware. Đưa cho nó một file cụt hay một file không phải PE, script sẽ báo lỗi rõ ràng thay vì crash.

## 10. Kết luận

Nếu phải tóm tắt cả bài trong vài câu:

- **Header** cho biết file là gì và chạy thế nào: kiến trúc, entry point, địa chỉ nạp, các cờ bảo mật.
- **Data Directories** là mục lục, chỉ tới các cấu trúc loader cần.
- **Section** chứa nội dung thật: code, dữ liệu, resource.
- **Import và Export** là "hợp đồng" giữa các module: bên này cần gì, bên kia cung cấp gì.

Ba điều mình mong bạn nhớ:

1. **Phân biệt file offset, RVA và VA.** RVA tính từ base trong bộ nhớ, không phải từ đầu file.
2. **Trên disk khác trong bộ nhớ.** Alignment làm section giãn ra; `.bss` chỉ có trong bộ nhớ; overlay chỉ có trên disk.
3. **Đừng tin tên section hay timestamp.** Hãy tin Data Directories và luôn kiểm chứng chéo.

Bài này mới dừng ở file nằm yên trên disk. Ở bài tiếp theo, mình sẽ theo chân Windows loader: map từng section vào bộ nhớ, áp relocation khi không nạp được ở `ImageBase`, resolve import (kể cả forwarder và API Set), chạy TLS callback và cuối cùng gọi entry point.

Nếu bạn thấy chỗ nào chưa đúng hoặc khó hiểu, cứ mở issue trên repo lab hoặc liên hệ mình qua GitHub nhé.

## Tài liệu tham khảo

- [Microsoft: PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Microsoft: Dynamic-Link Libraries](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-libraries)
- [0xRick: A dive into the PE file format](https://0xrick.github.io/win-internals/pe1/)
- [PE-bear](https://github.com/hasherezade/pe-bear)
- [pefile](https://github.com/erocarrera/pefile)
- [LIEF](https://lief.re/)
- [security-research-lab: mã nguồn của bài](https://github.com/0xhowie/security-research-lab/tree/main/windows-internals/pe-file-structure)

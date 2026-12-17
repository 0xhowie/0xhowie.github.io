---
title: "Understanding Windows PE File Structure"
description: "Đi qua từng phần của một file PE: DOS Header, PE Signature, COFF File Header, Optional Header, Data Directories, Section Table, Import và Export Table."
pubDate: 2026-12-20
category: windows-internals
tags:
  - Windows
  - PE
  - Reverse Engineering
draft: true
---

> **Bài nháp, chưa xuất bản.** Đây là dàn ý chi tiết. Mỗi mục gồm: ý chính, cấu trúc C liên quan, số liệu thật từ lab (đã đo), hình cần chụp và các lỗi hay gặp.
>
> **Lab:** `hello.exe` + `mathlib.dll` (MinGW-w64 GCC 16, x64, file mẫu lành tính tự build bằng `samples\build.ps1`), `notepad.exe` (MSVC, Windows 11) để so sánh, `kernel32.dll` để xem forwarder. Công cụ: `pe_parse.py`, `objdump`; người đọc có thể đối chiếu thêm bằng PE-bear hoặc HxD.
>
> **Hình:** sơ đồ (`*.svg`) vẽ từ số liệu lab; hình terminal (`term-*.svg`) là output thật của `pe_parse.py`, render lại thành SVG để chữ sắc nét và không lộ đường dẫn cá nhân.
>
> **Quy ước:** che tên máy, tên người dùng và đường dẫn cá nhân trong ảnh chụp và output. Số liệu dưới đây là của bản build bằng `build.ps1`. Build lại sẽ khác ở timestamp, checksum và địa chỉ runtime. GNU `ld` còn dựa vào **đường dẫn build** để sắp thứ tự import và chọn `ImageBase` của DLL, nên nếu build bằng lệnh khác thì các RVA trong Import Table cũng khác.

## 1. Giới thiệu

**Ý chính**

- Câu hỏi mở bài: double-click một file `.exe`, Windows làm sao biết:
  - nạp nó vào địa chỉ nào trong bộ nhớ;
  - chạy lệnh đầu tiên ở đâu;
  - cần những DLL nào và hàm nào trong DLL đó?
- Câu trả lời nằm trong các header của định dạng **PE (Portable Executable)**. PE dùng chung cho `.exe`, `.dll`, `.sys`, `.scr`, `.cpl`, `.ocx`, `.efi`. Trong bài, "image" nghĩa là một file PE khi đã được nạp.
- PE kế thừa từ COFF của Unix. Chữ "Portable" là portable giữa các kiến trúc (x86, x64, ARM64), không phải giữa các hệ điều hành.

**Vì sao cần hiểu PE**

- **Reverse engineering:** biết bắt đầu đọc từ đâu (entry point, export) và vì sao disassembler hiển thị tên hàm như `__imp_GetSystemInfo`.
- **Malware analysis / phòng thủ:** import, section, entropy, timestamp, chữ ký số là những dấu hiệu tĩnh đầu tiên mà analyst và sản phẩm bảo mật đều xem.
- **Nền cho các bài sau:** bài 02 (Windows loader nạp PE) và bài 03 (static analysis).

**Phạm vi bài**

- Bài này đi qua header, section, import và export.
- Chỉ nhắc tên, hẹn bài sau: resource, relocation, TLS, exception data, chữ ký Authenticode, .NET metadata.

## 2. Tổng quan file PE

### 2.1 Bố cục

<figure>
  <a href="/images/posts/pe-file-structure/pe-layout.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/pe-layout.svg" width="820" height="600" loading="lazy"
       alt="Sơ đồ bố cục file hello.exe từ offset 0: DOS header, DOS stub, PE signature, File header, Optional header, Data Directories, Section table, các section và overlay." /></a>
  <figcaption>Hình 1. Bố cục file PE theo thứ tự offset (hello.exe). Rich header không xuất hiện vì file được build bằng MinGW.</figcaption>
</figure>

Số liệu thật của `hello.exe`:

- `e_lfanew = 0x80` (không có Rich header);
- `SizeOfHeaders = 0x400`;
- 9 section;
- kích thước file 74 050 byte (khoảng 72 KB, phần lớn là bảng symbol ở overlay), `SizeOfImage = 0x22000` (136 KB khi nạp).

### 2.2 Ba loại địa chỉ (phần dễ nhầm nhất)

| Loại | Ý nghĩa | Ví dụ với entry point của `hello.exe` |
|---|---|---|
| File offset | vị trí byte trong file trên disk | `0x880` |
| RVA | khoảng cách tính từ **đầu image đã nạp** | `0x1480` |
| VA | `ImageBase + RVA` | `0x140001480` (nếu nạp đúng ImageBase) |

**Đính chính một hiểu lầm phổ biến:** nhiều tài liệu viết RVA là "offset từ đầu file". Điều đó **sai**. RVA tính từ base address trong bộ nhớ. RVA chỉ trùng với file offset trong vùng header, hoặc khi `FileAlignment == SectionAlignment` và section không bị giãn.

Công thức đổi RVA sang file offset:

```
section = section có VirtualAddress <= RVA < VirtualAddress + max(VirtualSize, SizeOfRawData)
offset  = RVA - section.VirtualAddress + section.PointerToRawData
```

<figure>
  <a href="/images/posts/pe-file-structure/rva-to-offset.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/rva-to-offset.svg" width="900" height="400" loading="lazy"
       alt="Ví dụ đổi RVA 0xA0A0 của chuỗi g_message sang file offset 0x7AA0 qua section .rdata." /></a>
  <figcaption>Hình 2. Đổi RVA sang file offset: tìm section chứa RVA, lấy khoảng cách trong section rồi cộng PointerToRawData.</figcaption>
</figure>

Một ví dụ khác: entry point RVA `0x1480` thuộc `.text` (VirtualAddress `0x1000`, PointerToRawData `0x400`), nên offset là `0x1480 - 0x1000 + 0x400 = 0x880`. Kiểm chứng bằng `pe_parse.py hello.exe --rva 0x1480`.

### 2.3 Alignment: disk khác memory

- **`FileAlignment`**: căn lề section **trên disk**. `hello.exe` dùng `0x200`, `notepad.exe` dùng `0x1000`.
- **`SectionAlignment`**: căn lề section **trong bộ nhớ**, thường `0x1000`, đúng bằng một trang 4 KB. `hello.exe` cũng tự in "Page size: 4096".
- Vì sao hai giá trị khác nhau: trên disk muốn tiết kiệm dung lượng; trong bộ nhớ mỗi section cần nằm trên trang riêng để có quyền R/W/X riêng.

<figure>
  <a href="/images/posts/pe-file-structure/disk-vs-memory.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/disk-vs-memory.svg" width="860" height="660" loading="lazy"
       alt="Hai cột so sánh các section của hello.exe trên disk và trong bộ nhớ; .bss không có trên disk nhưng chiếm 0x10AF8 byte trong bộ nhớ; overlay không được nạp." /></a>
  <figcaption>Hình 3. Cùng một file, hai cách bố trí. <code>.bss</code> chỉ tồn tại trong bộ nhớ, còn overlay chỉ tồn tại trên disk.</figcaption>
</figure>

## 3. DOS Header, DOS Stub, Rich Header và PE Signature

### 3.1 IMAGE_DOS_HEADER

```c
typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic;      // 0x00  "MZ" = 0x5A4D
    WORD e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc,
         e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    WORD e_res[4], e_oemid, e_oeminfo, e_res2[10];
    LONG e_lfanew;     // 0x3C  offset của "PE\0\0"
} IMAGE_DOS_HEADER;    // 64 byte
```

- Chỉ hai trường còn quan trọng:
  - `e_magic`: `MZ`, viết tắt tên Mark Zbikowski, kỹ sư MS-DOS;
  - `e_lfanew`: **luôn nằm ở offset 0x3C**.
- Các trường còn lại chỉ có nghĩa với MS-DOS; Windows loader bỏ qua.
- Ghi chú: `e_lfanew` là **file offset**. Khi image đã nạp, nó cũng là RVA, vì header được map nguyên vẹn.
- Hex thật của `hello.exe`:

<figure>
  <a href="/images/posts/pe-file-structure/hex-headers.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/hex-headers.svg" width="900" height="520" loading="lazy"
       alt="Hex dump 0xA0 byte đầu của hello.exe với các trường được tô màu: MZ, e_lfanew, DOS stub, chữ ký PE, File header và Magic của Optional header." /></a>
  <figcaption>Hình 4. 160 byte đầu của hello.exe. Từ <code>e_lfanew</code> (vàng) nhảy tới chữ ký <code>PE\0\0</code> (xanh lá).</figcaption>
</figure>

<figure>
  <a href="/images/posts/pe-file-structure/term-dos.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-dos.svg" width="698" height="333" loading="lazy"
       alt="Output pe_parse.py --part dos stub cho hello.exe: e_magic MZ, e_lfanew 0x80, DOS stub 64 byte." /></a>
  <figcaption>Hình 5. <code>pe_parse.py</code> đọc DOS header: <code>e_lfanew</code> tại offset <code>0x3C</code> trỏ tới <code>0x80</code>.</figcaption>
</figure>

- Giải thích little-endian: byte `80 00 00 00` đọc thành `0x00000080`.

### 3.2 DOS stub

- Stub là chương trình 16-bit thật. Từ offset 0x40, các byte `0e 1f ba 0e 00 b4 09 cd 21 b8 01 4c cd 21` tương ứng: `push cs; pop ds; mov dx, 0x0e; mov ah, 9; int 21h` (in chuỗi), rồi `mov ax, 4C01h; int 21h` (thoát).
- Chuỗi in ra kết thúc bằng `$`, theo quy ước của hàm DOS `09h`.
- Stub có thể thay đổi bằng tùy chọn linker `/STUB`. Nó không phải header PE, nhưng parser cần nhảy qua đúng chỗ.

### 3.3 Rich header (chỉ có ở MSVC)

- Nằm giữa stub và `PE\0\0`. Nó bắt đầu bằng chuỗi `DanS` đã bị XOR, và kết thúc bằng chữ `Rich` theo sau là một khóa XOR 4 byte.
- Nội dung: danh sách các cặp (product id, build, count), tức công cụ MSVC nào đã tạo bao nhiêu object.
- Số liệu thật:
  - `notepad.exe` có Rich header, với chữ `Rich` ở offset `0xE8` và khóa `0xA4531774`, nên `e_lfanew = 0xF8`;
  - `hello.exe` (MinGW) không có Rich header, nên `e_lfanew = 0x80`.
- Giá trị trong phân tích: dùng để so sánh môi trường build giữa các mẫu (threat intel). Khi so sánh cần nhớ header này có thể bị làm giả.

### 3.4 PE Signature và IMAGE_NT_HEADERS

```c
typedef struct _IMAGE_NT_HEADERS64 {
    DWORD                   Signature;      // "PE\0\0" = 0x00004550
    IMAGE_FILE_HEADER       FileHeader;     // 20 byte
    IMAGE_OPTIONAL_HEADER64 OptionalHeader; // 240 byte (0xF0)
} IMAGE_NT_HEADERS64;
```

- Bản 32-bit và 64-bit chỉ khác ở Optional Header.
- Lỗi hay gặp: viết hằng signature là `0x50450000`. Byte trong file là `50 45 00 00`; khi đọc thành DWORD little-endian, giá trị là **`0x00004550`** (`IMAGE_NT_SIGNATURE`).
- Ghi chú thực tế: kiểm tra `MZ`, `e_lfanew` nằm trong file, và `PE\0\0` là ba bước đầu của mọi parser. File "giả PE" thường hỏng ngay ở đây.

## 4. COFF File Header (IMAGE_FILE_HEADER)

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

Hex của `hello.exe` tại `0x84`: `6486 0900 396c 1e6b 00a2 0000 cc05 0000 f000 2602`.

| Trường | `hello.exe` | `notepad.exe` | Ghi chú cho bài |
|---|---|---|---|
| Machine | `0x8664` AMD64 | `0x8664` | x86 là `0x14C`, ARM64 là `0xAA64` |
| NumberOfSections | 9 | 8 | |
| TimeDateStamp | `0x6B1E6C39` (đúng thời điểm build) | `0x5B9DF104` | notepad dùng **reproducible build**: giá trị là hash, không phải thời gian |
| PointerToSymbolTable | `0xA200` | 0 | MinGW giữ bảng symbol COFF nếu không build với `-s` |
| NumberOfSymbols | `0x5CC` (1484) | 0 | nhờ vậy `objdump` thấy được tên `main`, `g_counter` |
| SizeOfOptionalHeader | `0xF0` | `0xF0` | `0xE0` với PE32 |
| Characteristics | `0x0226` | `0x0022` | `mathlib.dll` là `0x2226`: thêm bit `DLL` (0x2000) |

Điểm cần giảng:

- **`TimeDateStamp` không đáng tin tuyệt đối.** Nó có thể là hash (`/Brepro`), có thể bị sửa tay, hoặc nằm ở tương lai. Khi dùng làm bằng chứng, hãy đối chiếu với nguồn khác như debug directory hay chữ ký số.
- **`SizeOfOptionalHeader` là cách đúng để tìm Section Table.** Không nên cộng `sizeof(IMAGE_NT_HEADERS)`, vì cách đó giả định Optional Header có đúng 16 Data Directory. Trong C, dùng macro `IMAGE_FIRST_SECTION(nt)`.
- Bảng symbol giúp người mới thấy tên hàm. Bản release và malware thường đã bị strip.

## 5. Optional Header (IMAGE_OPTIONAL_HEADER64)

- Tên gọi "optional" vì **object file (.obj) không có** header này. Với image, nó là bắt buộc.
- Có hai biến thể, phân biệt bằng `Magic`:
  - `0x10B` = PE32;
  - `0x20B` = PE32+.
- PE32+ khác ở chỗ: bỏ `BaseOfData`; `ImageBase` và bốn trường stack/heap dài 8 byte. Tổng kích thước là 240 byte, so với 224 byte của PE32.
- Lỗi hay gặp: kiểm tra `Magic` bằng macro `IMAGE_NT_OPTIONAL_HDR_MAGIC`. Macro này phụ thuộc kiến trúc **lúc biên dịch parser**, nên parser 64-bit sẽ từ chối file 32-bit. Parser tốt nên đọc `Magic` rồi chọn layout tương ứng, như `pe_parse.py` làm.

Nhóm theo mục đích, so sánh hai file:

| Nhóm | Trường | `hello.exe` | `notepad.exe` | Điểm giảng |
|---|---|---|---|---|
| Chạy từ đâu | AddressOfEntryPoint | `0x1480` | `0x19C0` | **Không phải `main`** (`main` ở RVA `0x14D0`). Entry point là `mainCRTStartup` (bảng symbol xác nhận), nó khởi tạo runtime rồi mới gọi `main` |
| Nạp vào đâu | ImageBase | `0x140000000` | `0x140000000` | mặc định của exe x64. `mathlib.dll` là `0x328D80000` (GNU ld tự chọn theo tên file) |
| | Base lúc chạy | ví dụ `0x7FF77C5B0000` | | do ASLR, đổi sau mỗi lần khởi động máy. `hello.exe` tự in ra giá trị này |
| Bố trí | SectionAlignment / FileAlignment | `0x1000` / `0x200` | `0x1000` / `0x1000` | |
| | SizeOfImage / SizeOfHeaders | `0x22000` / `0x400` | `0x5A000` / `0x1000` | |
| | SizeOfCode / SizeOfUninitializedData | `0x7400` / `0x10C00` | `0x28000` / 0 | `.bss` có 64 KB `g_buffer` |
| Môi trường | Subsystem | 3 (CUI, console) | 2 (GUI) | quyết định có mở console hay không |
| | Major/MinorSubsystemVersion | 5.2 | 10.0 | phiên bản Windows tối thiểu |
| | Linker version | 2.47 (GNU ld) | 14.38 (MSVC) | dấu vết của toolchain |
| Bảo mật | DllCharacteristics | `0x0160` | `0xC160` | xem bảng dưới |
| Khác | CheckSum | `0x17E89` | `0x5AF26` | bắt buộc đúng với driver; exe user-mode không kiểm |
| | Stack reserve/commit | 2 MB / 4 KB | 512 KB / 68 KB | |

Các cờ trong DllCharacteristics:

| Cờ | Giá trị | Ý nghĩa | hello | notepad |
|---|---|---|---|---|
| HIGH_ENTROPY_VA | 0x0020 | ASLR 64-bit dùng không gian địa chỉ lớn | ✓ | ✓ |
| DYNAMIC_BASE | 0x0040 | cho phép ASLR (cần có `.reloc`) | ✓ | ✓ |
| NX_COMPAT | 0x0100 | tương thích DEP | ✓ | ✓ |
| GUARD_CF | 0x4000 | Control Flow Guard | ✗ | ✓ |
| TERMINAL_SERVER_AWARE | 0x8000 | | ✗ | ✓ |

- Liên hệ bộ nhớ: DEP và ASLR là cơ chế ở cấp hệ điều hành; các cờ ở đây chỉ là "lời xin" của file. Không có `DYNAMIC_BASE` thì loader cố nạp đúng `ImageBase`.
- Ví dụ disassembly cho entry point: `objdump -d hello.exe --start-address=0x140001480`, cho thấy đây là code CRT chứ không phải `main`.

## 6. Data Directories

```c
typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;   // RVA (riêng mục SECURITY là file offset)
    DWORD Size;
} IMAGE_DATA_DIRECTORY;
```

- Là mảng `NumberOfRvaAndSizes` phần tử (gần như luôn bằng 16) ở cuối Optional Header. Nó là **mục lục**: loader và parser tra mảng này thay vì tìm section theo tên.
- Lỗi hay gặp: không tin tên section. Import có thể nằm trong `.idata` (MinGW) hoặc `.rdata` (MSVC), hoặc trong section tên bất kỳ.

| # | Tên | `hello.exe` | `notepad.exe` | Ghi chú |
|---|---|---|---|---|
| 0 | EXPORT | – | – | exe thường không export. `mathlib.dll` có |
| 1 | IMPORT | `0x1F000` (.idata) | `0x309C0` (.rdata) | mục 8.1 |
| 2 | RESOURCE | `0x20000` (.rsrc, 0x320) | `0x3A000` (0x1E1D0) | `hello.exe` chỉ có manifest; notepad có icon, menu, string |
| 3 | EXCEPTION | `.pdata` | `.pdata` | unwind info x64, bắt buộc để xử lý exception |
| 4 | SECURITY | – | – | **ngoại lệ**: giá trị là file offset. Chữ ký Authenticode nằm ở overlay, không được map. notepad hệ thống được ký bằng catalog nên không có mục này |
| 5 | BASERELOC | `.reloc` | `.reloc` | dùng khi không nạp được ở ImageBase. Hẹn bài 02 |
| 6 | DEBUG | – | ✓ | chứa đường dẫn PDB. Nhớ che đường dẫn cá nhân |
| 9 | TLS | – | – | TLS callback chạy **trước** entry point. Hẹn bài sau |
| 10 | LOAD_CONFIG | – | ✓ | chứa bảng CFG, nên đi cùng cờ `GUARD_CF` |
| 12 | IAT | `0x1F1F8` | `0x298D8` | vùng IAT gộp chung, loader cần ghi vào đây |
| 13 | DELAY_IMPORT | – | ✓ (`.rdata`; IAT delay ở `.didat`) | DLL chỉ nạp khi hàm được gọi lần đầu |
| 14 | COM_DESCRIPTOR | – | – | khác 0 thì đây là file .NET |


<figure>
  <a href="/images/posts/pe-file-structure/term-dirs-notepad.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-dirs-notepad.svg" width="589" height="428" loading="lazy"
       alt="Output pe_parse.py --part dirs cho notepad.exe: 16 Data Directory, tô sáng Import, Load Config, IAT, Delay Import." /></a>
  <figcaption>Hình 6. Data Directories của <code>notepad.exe</code>. Import, IAT, Load Config và Delay Import đều nằm trong <code>.rdata</code>, nên không thể tìm chúng theo tên section.</figcaption>
</figure>

- Ghi chú: Microsoft PE Format **có tài liệu** cho Export Directory Table và Import Directory Table. Một số tài liệu khác nói chúng "undocumented"; điều đó không đúng.

## 7. Section Table

```c
typedef struct _IMAGE_SECTION_HEADER {
    BYTE  Name[8];                 // không bắt buộc kết thúc bằng '\0'
    union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
    DWORD VirtualAddress;          // RVA
    DWORD SizeOfRawData;           // bội số FileAlignment
    DWORD PointerToRawData;        // file offset
    DWORD PointerToRelocations, PointerToLinenumbers;   // 0 với image
    WORD  NumberOfRelocations, NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER;            // 40 byte
```

Section của `hello.exe` (số liệu thật):

| Section | VirtualAddress | VirtualSize | RawPtr | Quyền | Nội dung |
|---|---|---|---|---|---|
| .text | `0x1000` | `0x73D0` | `0x400` | R-X | code; `main` ở RVA `0x14D0` |
| .data | `0x9000` | `0x120` | `0x7800` | RW- | `g_counter = 42` ở đầu section |
| .rdata | `0xA000` | `0x1120` | `0x7A00` | R-- | `g_message` ở RVA `0xA0A0`, file offset `0x7AA0` |
| .pdata / .xdata | `0xC000` / `0xD000` | | | R-- | thông tin unwind |
| **.bss** | `0xE000` | **`0x10AF8`** | **0** | RW- | `g_buffer` 64 KB: **không tồn tại trên disk** |
| .idata | `0x1F000` | `0x754` | `0x9400` | R-- | import |
| .rsrc | `0x20000` | `0x320` | `0x9C00` | R-- | manifest |
| .reloc | `0x21000` | `0x64` | `0xA000` | R-- | relocation |

<figure>
  <a href="/images/posts/pe-file-structure/term-sections.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-sections.svg" width="916" height="333" loading="lazy"
       alt="Output pe_parse.py --part sections cho hello.exe: 9 section; .bss có VirtSize 0x10af8 và RawSize 0; overlay 32 578 byte." /></a>
  <figcaption>Hình 7. Section Table của <code>hello.exe</code>: <code>.bss</code> có RawSize 0 nhưng VirtSize <code>0x10af8</code>; phần cuối file là overlay.</figcaption>
</figure>

- Bài tập: tìm chuỗi "Hello from the PE lab!" bằng HxD tại offset `0x7AA0`, rồi kiểm lại bằng công thức ở mục 2.2.
- **Tên section chỉ là quy ước.** notepad có section `fothk` (code) và `.didat` (chứa IAT của delay import). Loader không quan tâm tên section.
- `Characteristics`: `CODE` 0x20, `INITIALIZED_DATA` 0x40, `UNINITIALIZED_DATA` 0x80, `EXECUTE` 0x20000000, `READ` 0x40000000, `WRITE` 0x80000000. Loader chuyển các bit này thành quyền trang khi map.
- Liên hệ bộ nhớ: section vừa Write vừa Execute tương ứng `PAGE_EXECUTE_READWRITE`. Đây là điều hiếm gặp ở chương trình bình thường, nên là dấu hiệu đáng chú ý.

**Dấu hiệu bất thường khi phân tích tĩnh** (chỉ nêu dấu hiệu, chi tiết để bài 03):

- section vừa W vừa X;
- entry point không nằm trong section code đầu tiên;
- entropy gần 8.0 (dữ liệu nén hoặc mã hóa); để so sánh, `.text` của notepad có entropy khoảng 6.28;
- `SizeOfRawData = 0` nhưng `VirtualSize` rất lớn, ở một section **có quyền thực thi**;
- tên section lạ hoặc rỗng, hoặc số section bất thường.

## 8. Import Table và Export Table

### 8.1 Import Table

**Vấn đề cần giải:** lúc build, linker không biết `GetSystemInfo` nằm ở địa chỉ nào (vì ASLR và vì phiên bản Windows khác nhau). Cách giải là để code gọi **gián tiếp** qua một ô nhớ (IAT); loader điền địa chỉ thật vào ô đó lúc nạp.

```c
typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    union { DWORD Characteristics; DWORD OriginalFirstThunk; }; // RVA của ILT (INT)
    DWORD TimeDateStamp;   // 0, hoặc -1 nếu bound import
    DWORD ForwarderChain;
    DWORD Name;            // RVA tới tên DLL, vd. "KERNEL32.dll"
    DWORD FirstThunk;      // RVA của IAT
} IMAGE_IMPORT_DESCRIPTOR;  // 20 byte; mảng kết thúc bằng một phần tử toàn 0

typedef struct _IMAGE_IMPORT_BY_NAME {
    WORD Hint;             // chỉ số đoán trước trong bảng tên export của DLL đích
    CHAR Name[1];
} IMAGE_IMPORT_BY_NAME;
```

- Mỗi thunk (8 byte ở x64): bit 63 bật nghĩa là import bằng **ordinal**; ngược lại, giá trị là RVA tới `IMAGE_IMPORT_BY_NAME`.

<figure>
  <a href="/images/posts/pe-file-structure/import-table.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/import-table.svg" width="900" height="600" loading="lazy"
       alt="Sơ đồ import của hello.exe tới mathlib.dll: descriptor trỏ tới ILT, tên DLL và IAT; ILT trỏ tới hint/name add và multiply; IAT sau khi nạp chứa địa chỉ thật." /></a>
  <figcaption>Hình 8. Import Table với giá trị thật của descriptor <code>mathlib.dll</code>. Trên disk ILT và IAT giống nhau; sau khi nạp, loader ghi đè IAT bằng địa chỉ thật, còn ILT giữ nguyên.</figcaption>
</figure>

- Số liệu `hello.exe`:
  - 3 DLL, tổng 50 hàm: `KERNEL32.dll` (15), `msvcrt.dll`, `mathlib.dll` (2);
  - descriptor đầu tiên là `mathlib.dll` (RVA `0x1F000`): ILT `0x1F050`, Name `0x1F66C`, IAT `0x1F1F8`. Tiếp theo là KERNEL32 (IAT `0x1F210`) và msvcrt (IAT `0x1F290`);
  - `mathlib.dll`: `add` có hint 0, `multiply` có hint 1, khớp với thứ tự tên trong export của DLL.
- **Code gọi hàm import thế nào** (`objdump -d`):

```
1400014e1:  ff 15 59 dd 01 00   call *0x1dd59(%rip)   # 14001f240 <__imp_GetSystemInfo>
1400014ff:  ff 15 fb dc 01 00   call *0x1dcfb(%rip)   # 14001f200 <__imp_multiply>
```

  `call [rip+disp]` đọc địa chỉ từ ô IAT. Ô `0x1F240` nằm trong IAT của KERNEL32 (bắt đầu ở `0x1F210`, phần tử thứ 7 trong 15); ô `0x1F200` là phần tử thứ 2 trong IAT của `mathlib.dll`.

<figure>
  <a href="/images/posts/pe-file-structure/term-imports.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-imports.svg" width="669" height="428" loading="lazy"
       alt="Output pe_parse.py --part imports cho hello.exe: mathlib.dll, KERNEL32.dll, msvcrt.dll với ILT, Name, IAT và các hàm." /></a>
  <figcaption>Hình 9. Import Table của <code>hello.exe</code>: 3 descriptor, mỗi descriptor có ILT, tên DLL và IAT riêng.</figcaption>
</figure>

- **Import phản ánh cả runtime, không chỉ code mình viết.** `hello.c` chỉ gọi `GetSystemInfo` và `GetModuleHandleA`, nhưng file lại import cả `VirtualProtect`, `VirtualQuery`, `Sleep`, `SetUnhandledExceptionFilter`… Đó là code khởi tạo của CRT MinGW. Bài học: không kết luận hành vi chỉ từ một API riêng lẻ.
- **Ý nghĩa trong phân tích và phòng thủ:**
  - danh sách import phác họa khả năng của chương trình, ví dụ nhóm API file + crypto, nhóm mạng, nhóm thao tác process khác;
  - sản phẩm bảo mật cũng dùng nó làm tín hiệu heuristic;
  - ngược lại, một file có **rất ít import** (chỉ `LoadLibrary` và `GetProcAddress`) là dấu hiệu nó tự resolve API lúc chạy. Đây là chủ đề của bài 04;
  - chi tiết cách đánh giá để bài 03.
- Hai cách liên kết DLL, nhắc ngắn:
  - **load-time** (qua Import Table, như `hello.exe` → `mathlib.dll`);
  - **run-time** (`LoadLibrary` + `GetProcAddress`, không để lại dấu trong Import Table);
  - **delay-load** nằm giữa hai cách trên (notepad, `.didat`).
- Loader điền IAT thế nào, khi nào gặp bound import → bài 02.

### 8.2 Export Table

```c
typedef struct _IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics, TimeDateStamp;
    WORD  MajorVersion, MinorVersion;
    DWORD Name;                  // RVA tên module
    DWORD Base;                  // ordinal của phần tử đầu tiên trong EAT
    DWORD NumberOfFunctions;     // số ô trong EAT (kể cả ô trống)
    DWORD NumberOfNames;
    DWORD AddressOfFunctions;    // EAT:  DWORD[NumberOfFunctions], RVA hàm
    DWORD AddressOfNames;        // DWORD[NumberOfNames], RVA tên, sắp xếp A→Z
    DWORD AddressOfNameOrdinals; // WORD[NumberOfNames], chỉ số vào EAT
} IMAGE_EXPORT_DIRECTORY;
```

**Tra một tên thành địa chỉ:**

<figure>
  <a href="/images/posts/pe-file-structure/export-table.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/export-table.svg" width="900" height="560" loading="lazy"
       alt="Sơ đồ Export Table của mathlib.dll: AddressOfNames, AddressOfNameOrdinals và AddressOfFunctions; ô thứ 5 là secret_square, chỉ export bằng ordinal." /></a>
  <figcaption>Hình 10. Export Table của <code>mathlib.dll</code>: tên → chỉ số → RVA. Ô [4] chỉ export bằng ordinal, nên không có tên nào trỏ tới.</figcaption>
</figure>


1. Tìm nhị phân trong `AddressOfNames`; đây là lý do mảng tên được sắp xếp, và cũng là ý nghĩa của "hint" ở phía import.
2. Lấy chỉ số `i`, tra `AddressOfNameOrdinals[i]` ra `idx`.
3. `AddressOfFunctions[idx]` là RVA của hàm. Ordinal "công khai" là `Base + idx`.
4. Lỗi hay gặp: `AddressOfNameOrdinals` chứa **chỉ số vào EAT, không phải ordinal**. Muốn ra ordinal phải cộng `Base`.

**Số liệu `mathlib.dll`:**

| Trường | Giá trị |
|---|---|
| Base | 1 |
| NumberOfFunctions | 5 |
| NumberOfNames | 2 |
| EAT | `[0]` `0x1430` add (ordinal 1), `[1]` `0x1434` multiply (ordinal 2), `[2]`, `[3]` trống, `[4]` `0x143A` (ordinal 5) |

- `secret_square` được khai báo `@5 NONAME` trong `mathlib.def`, nên chỉ export bằng ordinal: có trong EAT nhưng không có tên. Vì vậy `NumberOfNames < NumberOfFunctions`, và EAT có ô trống.
- **Forwarder:** nếu RVA trong EAT trỏ **vào chính vùng Export Directory**, giá trị đó là chuỗi `"DLL.Hàm"` chứ không phải code.
  - `kernel32.dll` trên máy lab có 1698 export, trong đó 211 là forwarder;
  - ví dụ: `AcquireSRWLockExclusive → NTDLL.RtlAcquireSRWLockExclusive`, `AddDllDirectory → api-ms-win-core-libraryloader-l1-1-0.AddDllDirectory` (API Set, nhắc ngắn, hẹn bài 02).
<figure>
  <a href="/images/posts/pe-file-structure/term-forwarders.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-forwarders.svg" width="916" height="352" loading="lazy"
       alt="Output pe_parse.py --part exports cho kernel32.dll: 1698 hàm, 211 forwarder; ví dụ AcquireSRWLockExclusive forward tới NTDLL.RtlAcquireSRWLockExclusive." /></a>
  <figcaption>Hình 11. Một phần Export Table của <code>kernel32.dll</code>: 211/1698 export là forwarder, phần lớn trỏ sang <code>NTDLL</code> và <code>kernelbase</code>.</figcaption>
</figure>

- Liên hệ: `GetProcAddress` chính là quá trình tra cứu này. Nhiều kỹ thuật (và công cụ phân tích) tự duyệt Export Table của DLL đã nạp thay vì gọi `GetProcAddress`. Hẹn bài 04.
- Ghi chú DLL entry point: `DllMain` được gọi với `DLL_PROCESS_ATTACH`, `DLL_THREAD_ATTACH`, `DLL_THREAD_DETACH`, `DLL_PROCESS_DETACH`. Entry point của `mathlib.dll` (RVA `0x1320`) cũng là CRT, giống exe.

## 9. Phân tích thực tế

**Quy trình 5 bước trên `hello.exe`.** Mỗi bước có một đoạn output của `pe_parse.py`, kèm tham chiếu tới hình tương ứng ở trên.

<figure>
  <a href="/images/posts/pe-file-structure/term-coff-rva.svg" target="_blank" rel="noopener"><img src="/images/posts/pe-file-structure/term-coff-rva.svg" width="974" height="390" loading="lazy"
       alt="Output pe_parse.py cho hello.exe: COFF header (AMD64, 9 section, SizeOfOptionalHeader 0xF0) và đổi RVA 0xA0A0 sang file offset 0x7AA0." /></a>
  <figcaption>Hình 12. COFF header của <code>hello.exe</code> và phép đổi RVA của <code>g_message</code> sang file offset.</figcaption>
</figure>


1. **Có phải PE không?** `MZ` → `e_lfanew = 0x80` → `PE\0\0`. Không có Rich header, nên đây không phải file MSVC.
2. **COFF:** AMD64, 9 section, timestamp hợp lý, còn bảng symbol.
3. **Optional:** PE32+, console, entry point `0x1480` nằm trong `.text`, có ASLR/DEP, không có CFG.
4. **Section:** quyền hợp lý; `.bss` 64 KB không có trên disk; entropy bình thường.
5. **Import/Export:** 3 DLL, 50 hàm, trong đó phần lớn là của CRT.

**Bài tập cho người đọc**

- Đổi entry point và `g_message` ra file offset bằng tay, rồi so với `--rva`.
- Chạy `hello.exe` nhiều lần, hoặc khởi động lại máy, rồi so base address in ra với `ImageBase`.
- Build lại với `-s`. Quan sát `PointerToSymbolTable` về 0, kích thước file giảm, và `objdump -d` mất tên hàm.
- Build lại với `-Wl,--disable-dynamicbase`. Quan sát cờ `DYNAMIC_BASE` biến mất và base lúc chạy trùng `ImageBase`.
- So sánh `hello.exe` và `notepad.exe` theo bảng ở mục 4 và 5.
- Tìm forwarder trong `kernel32.dll`:

  ```
  pe_parse.py kernel32.dll --part exports --limit 0 | findstr forward
  ```

**Script `pe_parse.py`**

- Vì sao tự viết bằng `struct`: để thấy rõ từng offset và từng trường.
- Khi làm thật nên dùng `pefile` hoặc LIEF.
- Liệt kê các kiểm tra biên mà một parser cần có: `e_lfanew` nằm trong file, RVA không ánh xạ được, chuỗi không kết thúc. Lý do: chính các file dị dạng là thứ hay gặp khi phân tích.
- Link tới repo `security-research-lab`.

## 10. Kết luận

- Tóm tắt bằng một câu mỗi phần:
  - header cho biết "file là gì và chạy thế nào";
  - Data Directories là mục lục;
  - section chứa nội dung;
  - Import/Export là hợp đồng giữa các module.
- Ba điều cần nhớ:
  1. Phân biệt file offset, RVA và VA. RVA tính từ base trong bộ nhớ, không phải từ đầu file.
  2. Disk khác memory: alignment và `.bss`.
  3. Không tin tên section hay timestamp. Hãy tin Data Directories và kiểm chứng chéo.
- Bài tiếp theo: Windows loader nạp PE thế nào. Gồm: map section, áp relocation, resolve import và forwarder, API Set, TLS callback, rồi gọi entry point.

## Tài liệu tham khảo

- [Microsoft – PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Microsoft – Dynamic-Link Libraries](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-libraries)
- [0xRick – A dive into the PE file format](https://0xrick.github.io/win-internals/pe1/)
- [PE-bear](https://github.com/hasherezade/pe-bear)
- [pefile](https://github.com/erocarrera/pefile)
- [LIEF](https://lief.re/)

/**
 * Tài nguyên học & nghiên cứu – dùng cho trang /resources/. Xem SPEC.md §6.
 * Thêm/sửa ở đây; trang tự cập nhật. Chỉ đưa link chính thống, công khai.
 */

export interface Resource {
  name: string;
  /** Mô tả ngắn, tiếng Việt: dùng để làm gì, vì sao nên đọc/dùng. */
  description: string;
  url: string;
}

export interface ResourceGroup {
  /** Dùng làm id anchor, vd. /resources/#tools */
  id: string;
  title: string;
  description: string;
  items: Resource[];
}

export const RESOURCE_GROUPS: ResourceGroup[] = [
  {
    id: 'docs',
    title: 'Tài liệu chính thức',
    description: 'Nguồn gốc của mọi thứ. Khi nghi ngờ, quay về đây.',
    items: [
      {
        name: 'Microsoft – PE Format',
        description: 'Đặc tả chính thức định dạng Portable Executable: mọi header, section và data directory.',
        url: 'https://learn.microsoft.com/en-us/windows/win32/debug/pe-format',
      },
      {
        name: 'Microsoft – Win32 API',
        description: 'Tài liệu tham chiếu Windows API, dùng để tra hàm gặp trong import table của mẫu phân tích.',
        url: 'https://learn.microsoft.com/en-us/windows/win32/api/',
      },
      {
        name: 'MITRE ATT&CK',
        description: 'Cơ sở tri thức về kỹ thuật tấn công, dùng để gọi tên và phân loại hành vi malware.',
        url: 'https://attack.mitre.org/',
      },
    ],
  },
  {
    id: 'books',
    title: 'Sách',
    description: 'Những cuốn sách nền tảng mình dùng để học.',
    items: [
      {
        name: 'Windows Internals (7th Edition)',
        description: 'Pavel Yosifovich, Alex Ionescu, Mark Russinovich, David Solomon. Cuốn “kinh thánh” về kiến trúc Windows.',
        url: 'https://learn.microsoft.com/en-us/sysinternals/resources/windows-internals',
      },
      {
        name: 'Practical Malware Analysis',
        description: 'Michael Sikorski, Andrew Honig. Nhập môn phân tích malware bài bản, có lab thực hành.',
        url: 'https://nostarch.com/malware',
      },
    ],
  },
  {
    id: 'tools',
    title: 'Công cụ',
    description: 'Công cụ mình dùng trong các bài viết. Tất cả đều có bản miễn phí.',
    items: [
      {
        name: 'PE-bear',
        description: 'Xem và phân tích cấu trúc file PE trực quan.',
        url: 'https://github.com/hasherezade/pe-bear',
      },
      {
        name: 'x64dbg',
        description: 'Debugger mã nguồn mở cho Windows, dùng để quan sát chương trình khi chạy.',
        url: 'https://x64dbg.com/',
      },
      {
        name: 'WinDbg',
        description: 'Debugger chính thức của Microsoft, mạnh cho cả user mode và kernel mode.',
        url: 'https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/',
      },
      {
        name: 'Sysinternals Suite',
        description: 'Process Explorer, Process Monitor, VMMap… để quan sát process, file, registry và bộ nhớ.',
        url: 'https://learn.microsoft.com/en-us/sysinternals/',
      },
      {
        name: 'Ghidra',
        description: 'Bộ công cụ reverse engineering miễn phí của NSA, có decompiler.',
        url: 'https://ghidra-sre.org/',
      },
    ],
  },
  {
    id: 'libraries',
    title: 'Thư viện Python',
    description: 'Dùng cho các đoạn script phân tích trong bài.',
    items: [
      {
        name: 'pefile',
        description: 'Đọc và phân tích file PE bằng Python.',
        url: 'https://github.com/erocarrera/pefile',
      },
      {
        name: 'LIEF',
        description: 'Đọc và chỉnh sửa file thực thi PE, ELF, Mach-O.',
        url: 'https://lief.re/',
      },
    ],
  },
];

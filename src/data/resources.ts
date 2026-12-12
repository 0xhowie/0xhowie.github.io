/**
 * Tài nguyên học & nghiên cứu – dùng cho trang /resources/. Xem SPEC.md §6.
 * Thêm/sửa ở đây; trang tự cập nhật. Chỉ đưa link chính thống, công khai.
 * Mỗi nhóm nên giữ khoảng 3–6 mục để trang không bị loãng.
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
        name: 'Microsoft – Windows Security',
        description: 'Tài liệu về các cơ chế bảo mật của Windows: Defender, Credential Guard, VBS, Smart App Control.',
        url: 'https://learn.microsoft.com/en-us/windows/security/',
      },
      {
        name: 'Microsoft – Windows Kernel-Mode Driver',
        description: 'Kiến trúc kernel mode: object manager, I/O, bộ nhớ, đồng bộ. Cần khi đọc về driver và rootkit.',
        url: 'https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/',
      },
      {
        name: 'Intel® 64 and IA-32 Architectures SDM',
        description: 'Tài liệu kiến trúc x86/x64 của Intel: tập lệnh, thanh ghi, paging. Tra cứu khi đọc assembly.',
        url: 'https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html',
      },
      {
        name: 'MITRE ATT&CK',
        description: 'Cơ sở tri thức về kỹ thuật tấn công, dùng để gọi tên và phân loại hành vi malware.',
        url: 'https://attack.mitre.org/',
      },
    ],
  },
  {
    id: 'windows-internals',
    title: 'Cơ chế Windows',
    description: 'Những nơi giải thích Windows hoạt động thế nào ở tầng thấp, kể cả phần Microsoft không công bố.',
    items: [
      {
        name: 'Geoff Chappell, Software Analyst',
        description: 'Nghiên cứu cực kỳ chi tiết về các cấu trúc và API không được tài liệu hóa của Windows.',
        url: 'https://www.geoffchappell.com/',
      },
      {
        name: 'Vergilius Project',
        description: 'Tra cứu định nghĩa cấu trúc kernel (EPROCESS, PEB, TEB…) theo từng phiên bản Windows.',
        url: 'https://www.vergiliusproject.com/',
      },
      {
        name: 'Windows Internals Blog',
        description: 'Blog của các tác giả bộ sách Windows Internals, đi sâu vào cơ chế kernel và bảo mật.',
        url: 'https://windows-internals.com/',
      },
      {
        name: 'Windows Syscall Tables (j00ru)',
        description: 'Bảng số hiệu system call của Windows qua từng phiên bản, cần khi tìm hiểu direct syscall.',
        url: 'https://j00ru.vexillium.org/syscalls/nt/64/',
      },
      {
        name: 'phnt (System Informer)',
        description: 'Header định nghĩa Native API và cấu trúc nội bộ của Windows, dùng được ngay trong code C.',
        url: 'https://github.com/winsiderss/phnt',
      },
    ],
  },
  {
    id: 'vulnerabilities',
    title: 'Theo dõi lỗ hổng & CVE',
    description: 'Cơ sở dữ liệu và bản tin cập nhật lỗ hổng, kể cả lỗ hổng đang bị khai thác.',
    items: [
      {
        name: 'CVE.org',
        description: 'Danh mục CVE chính thức, nơi mỗi lỗ hổng được gán mã định danh.',
        url: 'https://www.cve.org/',
      },
      {
        name: 'NVD – National Vulnerability Database',
        description: 'Thông tin chi tiết từng CVE: điểm CVSS, phiên bản bị ảnh hưởng, tham chiếu.',
        url: 'https://nvd.nist.gov/',
      },
      {
        name: 'CISA – Known Exploited Vulnerabilities',
        description: 'Danh sách lỗ hổng đã bị khai thác ngoài thực tế. Ưu tiên vá những lỗ hổng có trong đây.',
        url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
      },
      {
        name: 'Microsoft Security Update Guide',
        description: 'Bản vá bảo mật hằng tháng của Microsoft (Patch Tuesday), điểm khởi đầu cho patch diffing.',
        url: 'https://msrc.microsoft.com/update-guide',
      },
      {
        name: 'Zero Day Initiative – Advisories',
        description: 'Advisory của ZDI về các lỗ hổng được báo cáo qua chương trình của họ, kèm mô tả kỹ thuật.',
        url: 'https://www.zerodayinitiative.com/advisories/published/',
      },
      {
        name: 'Google Project Zero',
        description: 'Phân tích kỹ thuật sâu về lỗ hổng và exploit, nhiều bài về Windows.',
        url: 'https://googleprojectzero.blogspot.com/',
      },
    ],
  },
  {
    id: 'news',
    title: 'Tin tức bảo mật',
    description: 'Cập nhật nhanh các sự kiện, chiến dịch tấn công và lỗ hổng mới.',
    items: [
      {
        name: 'The Hacker News',
        description: 'Tin bảo mật hằng ngày: lỗ hổng, malware, chiến dịch tấn công.',
        url: 'https://thehackernews.com/',
      },
      {
        name: 'BleepingComputer',
        description: 'Tin nhanh về ransomware, lỗ hổng và bản vá, thường có hướng dẫn kỹ thuật đi kèm.',
        url: 'https://www.bleepingcomputer.com/',
      },
      {
        name: 'The Record',
        description: 'Tin tức an ninh mạng của Recorded Future, mạnh về các chiến dịch do nhà nước hậu thuẫn.',
        url: 'https://therecord.media/',
      },
      {
        name: 'SecurityWeek',
        description: 'Tin tức và phân tích bảo mật cho doanh nghiệp, cập nhật lỗ hổng và sự cố.',
        url: 'https://www.securityweek.com/',
      },
      {
        name: 'Krebs on Security',
        description: 'Điều tra chuyên sâu về tội phạm mạng của nhà báo Brian Krebs.',
        url: 'https://krebsonsecurity.com/',
      },
    ],
  },
  {
    id: 'threat-research',
    title: 'Phân tích malware & APT',
    description: 'Blog của các đội nghiên cứu bảo mật. Nguồn tốt để xem malware thật được phân tích thế nào.',
    items: [
      {
        name: 'Unit 42 – Palo Alto Networks',
        description: 'Nghiên cứu sâu về malware, chiến dịch APT và lỗ hổng, nhiều phân tích kỹ thuật chi tiết.',
        url: 'https://unit42.paloaltonetworks.com/',
      },
      {
        name: 'CrowdStrike Blog',
        description: 'Báo cáo về các nhóm APT và eCrime, kỹ thuật tấn công mới, kèm IOC.',
        url: 'https://www.crowdstrike.com/en-us/blog/',
      },
      {
        name: 'Huntress Blog',
        description: 'Phân tích sự cố thực tế từ SOC: chuỗi tấn công, công cụ kẻ tấn công dùng, cách phát hiện.',
        url: 'https://www.huntress.com/blog',
      },
      {
        name: 'Securelist – Kaspersky GReAT',
        description: 'Báo cáo APT, phân tích malware và thống kê mối đe dọa theo khu vực.',
        url: 'https://securelist.com/',
      },
      {
        name: 'The DFIR Report',
        description: 'Tái hiện từng bước các vụ xâm nhập thật, từ initial access đến ransomware, kèm timeline.',
        url: 'https://thedfirreport.com/',
      },
      {
        name: 'MITRE ATT&CK – Groups',
        description: 'Danh sách các nhóm tấn công, kỹ thuật họ dùng và báo cáo nguồn liên quan.',
        url: 'https://attack.mitre.org/groups/',
      },
    ],
  },
  {
    id: 'books',
    title: 'Sách',
    description: 'Những cuốn sách nền tảng mình dùng để học.',
    items: [
      {
        name: 'Practical Malware Analysis',
        description: 'Michael Sikorski, Andrew Honig. Nhập môn phân tích malware bài bản, có lab thực hành.',
        url: 'https://nostarch.com/malware',
      },
      {
        name: 'Windows Internals (7th Edition)',
        description: 'Pavel Yosifovich, Alex Ionescu, Mark Russinovich, David Solomon. Cuốn “kinh thánh” về kiến trúc Windows.',
        url: 'https://learn.microsoft.com/en-us/sysinternals/resources/windows-internals',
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

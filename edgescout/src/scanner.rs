//! 掃描核心：找出區網中的 Raspberry Pi / NVIDIA Jetson
//!
//! 辨識方式（依可信度排序）：
//!   1. MAC 位址 OUI（製造商前綴）
//!   2. 主機名稱（mDNS `xxx.local`、反向 DNS / NetBIOS）
//!   3. 第三方載板廠 MAC（Seeed / Auvidea / Connect Tech / 研華）
//!   4. SSH banner（Debian / Ubuntu）

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

// ---------------------------------------------------------------- OUI 表

/// Raspberry Pi / NVIDIA 官方網卡前綴 → 可信度「高」
const OUI_TABLE: &[(&str, &str)] = &[
    ("B8:27:EB", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("28:CD:C1", "Raspberry Pi"),
    ("D8:3A:DD", "Raspberry Pi"),
    ("2C:CF:67", "Raspberry Pi"),
    ("88:A2:9E", "Raspberry Pi"),
    ("00:04:4B", "NVIDIA Jetson"),
    ("48:B0:2D", "NVIDIA Jetson"),
    ("3C:6D:66", "NVIDIA Jetson"),
];

/// 第三方載板廠：Jetson 模組裝在這些載板上時，網卡 MAC 可能是載板廠的。
/// 研華 / Connect Tech 也做一般工業電腦，基本可信度為「低」，SSH 顯示 Ubuntu 時提升為「中」。
/// Waveshare 查無 IEEE 註冊前綴，其載板通常沿用模組本身的 NVIDIA MAC。
const CARRIER_OUIS: &[(&str, &str, Confidence)] = &[
    ("2C:F7:F1", "可能是 Jetson (Seeed reComputer)", Confidence::Mid),
    ("D8:86:0B:3", "可能是 Jetson (Auvidea 載板)", Confidence::Mid), // MA-M，前 28 bit
    ("00:0C:8B", "可能是 Jetson (Connect Tech 載板)", Confidence::Low),
    ("00:D0:C9", "可能是 Jetson (研華 Advantech)", Confidence::Low),
    ("74:FE:48", "可能是 Jetson (研華 Advantech)", Confidence::Low),
    ("00:0B:AB", "可能是 Jetson (研華 Advantech)", Confidence::Low),
    ("C4:00:AD", "可能是 Jetson (研華 Advantech)", Confidence::Low),
    ("00:14:53", "可能是 Jetson (研華 Advantech)", Confidence::Low),
];

/// 虛擬機網卡（VMware / Hyper-V / VirtualBox / QEMU），避免 SSH 線索誤判
const VM_OUIS: &[&str] = &["00:50:56", "00:0C:29", "00:05:69", "00:15:5D", "08:00:27", "52:54:00"];

// ---------------------------------------------------------------- 資料結構

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Confidence {
    High,
    Mid,
    Low,
    None,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "高",
            Confidence::Mid => "中",
            Confidence::Low => "低",
            Confidence::None => "",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    Pi,
    Jetson,
    Maybe,
    Other,
}

#[derive(Clone, Debug)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub hostname: String,
    pub kind: String,
    pub confidence: Confidence,
    pub reason: String,
    pub ssh: String,
}

impl Host {
    pub fn category(&self) -> Category {
        match self.kind.as_str() {
            "Raspberry Pi" => Category::Pi,
            "NVIDIA Jetson" => Category::Jetson,
            "" => Category::Other,
            _ => Category::Maybe,
        }
    }
}

/// 掃描階段與進度，供 GUI 執行緒讀取
#[derive(Default)]
pub struct Progress {
    pub phase: AtomicU8, // 0 = 準備, 1 = 偵測存活, 2 = 辨識裝置
    pub done: AtomicUsize,
    pub total: AtomicUsize,
    pub cancel: AtomicBool,
}

impl Progress {
    fn set(&self, phase: u8, total: usize) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.phase.store(phase, Ordering::Relaxed);
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------- 網段

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub base: Ipv4Addr,
    pub prefix: u8,
}

impl Network {
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Self {
        let mask = Self::mask_of(prefix);
        Network { base: Ipv4Addr::from(u32::from(ip) & mask), prefix }
    }
    fn mask_of(prefix: u8) -> u32 {
        if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) }
    }
    pub fn mask(&self) -> u32 {
        Self::mask_of(self.prefix)
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.base)
    }
    pub fn size(&self) -> u64 {
        1u64 << (32 - self.prefix as u32)
    }
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let start = u32::from(self.base);
        let n = self.size() as u32;
        if self.prefix >= 31 {
            return (0..n).map(|i| Ipv4Addr::from(start + i)).collect();
        }
        (1..n - 1).map(|i| Ipv4Addr::from(start + i)).collect()
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

impl FromStr for Network {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, p.trim().parse::<u8>().map_err(|_| format!("前綴長度錯誤：{s}"))?),
            None => (s, 24),
        };
        if prefix > 32 {
            return Err(format!("前綴長度錯誤：{s}"));
        }
        let ip = ip.trim().parse::<Ipv4Addr>().map_err(|_| format!("IP 格式錯誤：{s}"))?;
        Ok(Network::new(ip, prefix))
    }
}

/// 解析「192.168.1.0/24, 192.168.2.0/24」這類輸入
pub fn parse_networks(input: &str) -> Result<Vec<Network>, String> {
    let nets: Vec<Network> = input
        .replace('，', ",")
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(Network::from_str)
        .collect::<Result<_, _>>()?;
    if nets.is_empty() {
        return Err("請輸入網段".into());
    }
    let total: u64 = nets.iter().map(|n| n.size()).sum();
    if total > 4096 {
        return Err(format!("網段太大（{total} 個位址），請縮小到 /20 以內"));
    }
    Ok(nets)
}

/// 預設路由的本機 IP（不會真的送出封包）
pub fn local_ip() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

/// 本機各網卡的 (IP, 網段)；預設路由的排第一
pub fn local_interfaces() -> Vec<(Ipv4Addr, Network)> {
    let mut out = Vec::new();
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for i in ifs {
            if let if_addrs::IfAddr::V4(v4) = i.addr {
                if v4.ip.is_loopback() || v4.ip.is_link_local() {
                    continue;
                }
                let prefix = u32::from(v4.netmask).count_ones() as u8;
                out.push((v4.ip, Network::new(v4.ip, prefix)));
            }
        }
    }
    if let Some(primary) = local_ip() {
        out.sort_by_key(|(ip, _)| *ip != primary);
    }
    out
}

/// 供下拉選單使用的網段清單（太大的網段改用 /24）
pub fn suggested_networks() -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for (ip, net) in local_interfaces() {
        let n = if net.prefix < 22 { Network::new(ip, 24) } else { net };
        let s = n.to_string();
        if !v.contains(&s) {
            v.push(s);
        }
    }
    if v.is_empty() {
        v.push("192.168.1.0/24".into());
    }
    v
}

// ---------------------------------------------------------------- 存活偵測（Windows API）

fn ip_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

/// 送 ARP 取得 MAC。即使目標防火牆擋 ICMP 也會回應，只適用於同一網段。
#[cfg(windows)]
fn send_arp(ip: Ipv4Addr) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;
    let mut mac = [0u8; 8];
    let mut len: u32 = 6;
    let r = unsafe { SendARP(ip_to_u32(ip), 0, mac.as_mut_ptr().cast(), &mut len) };
    if r != 0 || len < 6 || mac[..6] == [0; 6] {
        return None;
    }
    Some(mac[..6].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

#[cfg(not(windows))]
fn send_arp(_ip: Ipv4Addr) -> Option<String> {
    None
}

/// ICMP ping（IcmpSendEcho，不會跳出主控台視窗）
#[cfg(windows)]
fn ping(ip: Ipv4Addr, timeout_ms: u32) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    unsafe {
        let h = IcmpCreateFile();
        if h.is_null() || h as isize == -1 {
            return false;
        }
        let data = [0x61u8; 32];
        let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 64];
        let n = IcmpSendEcho(
            h,
            ip_to_u32(ip),
            data.as_ptr().cast(),
            data.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            timeout_ms,
        );
        let ok = n > 0 && (*(reply.as_ptr() as *const ICMP_ECHO_REPLY)).Status == 0;
        IcmpCloseHandle(h);
        ok
    }
}

#[cfg(not(windows))]
fn ping(_ip: Ipv4Addr, _timeout_ms: u32) -> bool {
    false
}

// ---------------------------------------------------------------- 主機名稱查詢

fn read_dns_name(buf: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end: Option<usize> = None;
    for _ in 0..64 {
        let n = *buf.get(off)? as usize;
        if n == 0 {
            off += 1;
            return Some((labels.join("."), end.unwrap_or(off)));
        }
        if n & 0xC0 == 0xC0 {
            let ptr = (((n & 0x3F) << 8) | *buf.get(off + 1)? as usize) as usize;
            end.get_or_insert(off + 2);
            off = ptr;
            continue;
        }
        let label = buf.get(off + 1..off + 1 + n)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        off += 1 + n;
    }
    None
}

fn build_ptr_query(ip: Ipv4Addr, id: u16, unicast_response: bool) -> Vec<u8> {
    let o = ip.octets();
    let qname = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // flags, QD=1
    for label in qname.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // PTR
    let class: u16 = if unicast_response { 0x8001 } else { 1 }; // IN（+ QU 位元）
    pkt.extend_from_slice(&class.to_be_bytes());
    pkt
}

fn parse_ptr_answer(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]);
    let an = u16::from_be_bytes([data[6], data[7]]);
    let mut off = 12;
    for _ in 0..qd {
        off = read_dns_name(data, off)?.1 + 4;
    }
    for _ in 0..an {
        off = read_dns_name(data, off)?.1;
        let hdr = data.get(off..off + 10)?;
        let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
        let rdlen = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
        off += 10;
        if rtype == 12 {
            let name = read_dns_name(data, off)?.0;
            return Some(name.trim_end_matches('.').to_string());
        }
        off += rdlen;
    }
    None
}

/// mDNS 反向查詢：先直接問目標，沒回應再改用群播（部分 Jetson 只回群播）
fn mdns_name(ip: Ipv4Addr, timeout: Duration) -> String {
    mdns_query(ip, timeout, false)
        .or_else(|| mdns_query(ip, timeout, true))
        .unwrap_or_default()
}

fn mdns_query(ip: Ipv4Addr, timeout: Duration, multicast: bool) -> Option<String> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    sock.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into()).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    let id = if multicast { 0 } else { (u32::from(ip) as u16) ^ 0x5A5A };
    let pkt = build_ptr_query(ip, id, multicast);
    let dest = if multicast {
        sock.set_multicast_ttl_v4(255).ok()?;
        if let Some(me) = local_ip() {
            let _ = sock.set_multicast_if_v4(&me);
        }
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353)
    } else {
        SocketAddrV4::new(ip, 5353)
    };
    sock.send_to(&pkt, &dest.into()).ok()?;
    let udp: UdpSocket = sock.into();
    let mut buf = [0u8; 2048];
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        let (n, src) = udp.recv_from(&mut buf).ok()?;
        if src.ip() == IpAddr::V4(ip) {
            if let Some(name) = parse_ptr_answer(&buf[..n]) {
                return Some(name);
            }
        }
    }
    None
}

/// 反向 DNS（Windows 會一併嘗試 NetBIOS / LLMNR）
fn rdns_name(ip: Ipv4Addr) -> String {
    match dns_lookup::lookup_addr(&IpAddr::V4(ip)) {
        Ok(name) if name != ip.to_string() => name,
        _ => String::new(),
    }
}

fn ssh_banner(ip: Ipv4Addr, timeout: Duration) -> String {
    let Ok(mut s) = TcpStream::connect_timeout(&SocketAddr::from((ip, 22)), timeout) else {
        return String::new();
    };
    let _ = s.set_read_timeout(Some(timeout));
    let mut buf = [0u8; 256];
    match s.read(&mut buf) {
        Ok(n) => String::from_utf8_lossy(&buf[..n]).trim().to_string(),
        Err(_) => String::new(),
    }
}

// ---------------------------------------------------------------- 判斷

fn oui_match<'a, T>(mac: &str, table: &'a [T], key: impl Fn(&T) -> &str) -> Option<&'a T> {
    table
        .iter()
        .filter(|e| mac.starts_with(key(e)))
        .max_by_key(|e| key(e).len())
}

fn name_hint(name: &str) -> Option<&'static str> {
    let short = name.split('.').next().unwrap_or("").to_lowercase();
    if short.contains("raspberry") || short.contains("raspi") || short.contains("rpi") || short == "pi" {
        return Some("Raspberry Pi");
    }
    if let Some(rest) = short.strip_prefix("pi") {
        if rest.starts_with('-') || rest.starts_with(|c: char| c.is_ascii_digit()) {
            return Some("Raspberry Pi");
        }
    }
    if ["jetson", "orin", "xavier", "tegra"].iter().any(|k| short.contains(k)) {
        return Some("NVIDIA Jetson");
    }
    let token_hit = short
        .split(['-', '_'])
        .map(|t| t.trim_end_matches(|c: char| c.is_ascii_digit()))
        .any(|t| matches!(t, "nano" | "agx" | "nx"));
    if token_hit {
        return Some("NVIDIA Jetson");
    }
    None
}

pub fn classify(mac: &str, names: &[&str], banner: &str) -> (String, Confidence, String) {
    if let Some((p, kind)) = oui_match(mac, OUI_TABLE, |e| e.0) {
        return (kind.to_string(), Confidence::High, format!("MAC {p}"));
    }
    for n in names.iter().filter(|n| !n.is_empty()) {
        if let Some(kind) = name_hint(n) {
            return (kind.to_string(), Confidence::Mid, format!("名稱 {n}"));
        }
    }
    let b = banner.to_lowercase();
    if let Some((_, desc, conf)) = oui_match(mac, CARRIER_OUIS, |e| e.0) {
        let mut conf = *conf;
        let mut why = format!("MAC {}", &mac[..8.min(mac.len())]);
        if conf == Confidence::Low && b.contains("ubuntu") {
            conf = Confidence::Mid;
            why.push_str(" + SSH Ubuntu");
        }
        return (desc.to_string(), conf, why);
    }
    if VM_OUIS.iter().any(|p| mac.starts_with(p)) {
        return (String::new(), Confidence::None, String::new());
    }
    if b.contains("raspbian") {
        return ("Raspberry Pi".into(), Confidence::Mid, "SSH Raspbian".into());
    }
    if b.contains("debian") {
        return ("Linux (Debian，可能是樹莓派)".into(), Confidence::Low, "SSH Debian".into());
    }
    if b.contains("ubuntu") {
        return ("Linux (Ubuntu，可能是 Jetson)".into(), Confidence::Low, "SSH Ubuntu".into());
    }
    (String::new(), Confidence::None, String::new())
}

fn probe(ip: Ipv4Addr, mac: String) -> Host {
    let (m, r, s) = std::thread::scope(|sc| {
        let m = sc.spawn(|| mdns_name(ip, Duration::from_millis(800)));
        let r = sc.spawn(|| rdns_name(ip));
        let s = sc.spawn(|| ssh_banner(ip, Duration::from_millis(1000)));
        (
            m.join().unwrap_or_default(),
            r.join().unwrap_or_default(),
            s.join().unwrap_or_default(),
        )
    });
    let (kind, confidence, reason) = classify(&mac, &[&m, &r], &s);
    let hostname = if m.is_empty() { r } else { m };
    Host { ip, mac, hostname, kind, confidence, reason, ssh: s }
}

// ---------------------------------------------------------------- 平行執行

/// 以 `workers` 條執行緒平行處理；取消時回傳 None
fn par_map<T, R, F>(items: &[T], workers: usize, prog: &Progress, f: F) -> Option<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|sc| {
        for _ in 0..workers.min(items.len()).max(1) {
            let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn_scoped(sc, || {
                loop {
                    if prog.cancelled() {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    let r = f(&items[i]);
                    results.lock().unwrap()[i] = Some(r);
                    prog.done.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    if prog.cancelled() {
        return None;
    }
    Some(results.into_inner().unwrap().into_iter().flatten().collect())
}

// ---------------------------------------------------------------- 掃描

/// 掃描指定網段；被取消時回傳 None
pub fn scan(nets: &[Network], prog: &Progress) -> Option<Vec<Host>> {
    let ifaces = local_interfaces();
    let my_ips: Vec<Ipv4Addr> = ifaces.iter().map(|(ip, _)| *ip).collect();
    let on_link = |ip: Ipv4Addr| ifaces.iter().any(|(_, n)| n.contains(ip));

    let mut hosts: Vec<Ipv4Addr> = nets.iter().flat_map(|n| n.hosts()).collect();
    hosts.sort();
    hosts.dedup();
    hosts.retain(|ip| !my_ips.contains(ip));

    // 步驟 1：偵測存活（同網段用 ARP 取 MAC，跨網段用 ICMP）
    prog.set(1, hosts.len());
    let alive: Vec<(Ipv4Addr, Option<String>)> = par_map(&hosts, 256, prog, |&ip| {
        if on_link(ip) {
            if let Some(mac) = send_arp(ip) {
                return Some((ip, Some(mac)));
            }
            return None;
        }
        ping(ip, 700).then_some((ip, None))
    })?
    .into_iter()
    .flatten()
    .collect();

    // 步驟 2：查名稱、辨識裝置
    prog.set(2, alive.len());
    par_map(&alive, 64, prog, |(ip, mac)| probe(*ip, mac.clone().unwrap_or_default()))
}

// ---------------------------------------------------------------- 測試

#[cfg(test)]
mod tests {
    use super::*;
    const U: &str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18";

    #[test]
    fn classify_rules() {
        assert_eq!(classify("2C:F7:F1:23:65:9E", &[], U).1, Confidence::Mid);
        assert_eq!(classify("D8:86:0B:3A:11:22", &[], "").0, "可能是 Jetson (Auvidea 載板)");
        assert_eq!(classify("D8:86:0B:4A:11:22", &[], "").1, Confidence::None);
        assert_eq!(classify("74:FE:48:00:00:01", &[], "").1, Confidence::Low);
        assert_eq!(classify("74:FE:48:00:00:01", &[], U).1, Confidence::Mid);
        let (k, c, _) = classify("00:D0:C9:00:00:01", &["id-orin-nx.local"], U);
        assert_eq!((k.as_str(), c), ("NVIDIA Jetson", Confidence::Mid));
        assert_eq!(classify("48:B0:2D:00:00:01", &[], U).1, Confidence::High);
        assert_eq!(classify("00:50:56:B1:AF:D8", &[], U).1, Confidence::None);
        assert_eq!(classify("DC:A6:32:1B:83:6A", &[], "").0, "Raspberry Pi");
        assert_eq!(classify("", &["raspberrypi-2.local"], "").0, "Raspberry Pi");
        assert_eq!(classify("", &["nginx-01"], "").1, Confidence::None);
    }

    #[test]
    fn networks() {
        let n: Network = "192.168.1.77/24".parse().unwrap();
        assert_eq!(n.to_string(), "192.168.1.0/24");
        assert_eq!(n.hosts().len(), 254);
        assert!(parse_networks("10.0.0.0/16").is_err());
        assert_eq!(parse_networks("192.168.1.0/24， 192.168.2.0/24").unwrap().len(), 2);
    }
}

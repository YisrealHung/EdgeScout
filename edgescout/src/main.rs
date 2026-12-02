//! EdgeScout - 邊緣裝置偵察器
//! 快速找出區網中的 Raspberry Pi 與 NVIDIA Jetson

#![windows_subsystem = "windows"] // 不顯示主控台視窗

mod scanner;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Layout,
    Margin, RichText, Sense, Stroke, Vec2,
};
use egui_extras::{Column, TableBuilder};
use scanner::{Category, Confidence, Host, Network, Progress};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------- 配色
const BG: Color32 = Color32::from_rgb(0xF3, 0xF5, 0xF9);
const CARD: Color32 = Color32::WHITE;
const BORDER: Color32 = Color32::from_rgb(0xE2, 0xE6, 0xEE);
const HEADER: Color32 = Color32::from_rgb(0x0F, 0x17, 0x2A);
const HEADER_SUB: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
const TEXT: Color32 = Color32::from_rgb(0x1E, 0x29, 0x3B);
const MUTED: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
const ACCENT: Color32 = Color32::from_rgb(0x25, 0x63, 0xEB);
const DANGER: Color32 = Color32::from_rgb(0xDC, 0x26, 0x26);
const SLATE: Color32 = Color32::from_rgb(0x47, 0x55, 0x69);
const DISABLED: Color32 = Color32::from_rgb(0xCB, 0xD5, 0xE1);
const PI: Color32 = Color32::from_rgb(0xC5, 0x1A, 0x4A);
const PI_BG: Color32 = Color32::from_rgb(0xFD, 0xEC, 0xF1);
const JETSON: Color32 = Color32::from_rgb(0x76, 0xB9, 0x00);
const JETSON_BG: Color32 = Color32::from_rgb(0xEE, 0xF7, 0xDD);
const MAYBE: Color32 = Color32::from_rgb(0xD9, 0x77, 0x06);
const MAYBE_BG: Color32 = Color32::from_rgb(0xFF, 0xF7, 0xE6);
const NEW_BG: Color32 = Color32::from_rgb(0xFE, 0xF0, 0x8A);
const HEAD_BG: Color32 = Color32::from_rgb(0xEE, 0xF1, 0xF6);

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Ip,
    Hostname,
    Kind,
    Confidence,
    Mac,
    Reason,
}

enum RowAction {
    Copy(String),
    OpenWeb(Ipv4Addr),
}

struct ScanJob {
    prog: Arc<Progress>,
    handle: JoinHandle<Option<Vec<Host>>>,
    started: Instant,
}

struct App {
    net_input: String,
    suggestions: Vec<String>,
    local_ip: String,
    hosts: Vec<Host>,
    scanned_once: bool,
    show_all: bool,
    watch: bool,
    watch_secs: u32,
    next_watch: Option<Instant>,
    seen: Option<HashSet<Ipv4Addr>>,
    new_ips: HashSet<Ipv4Addr>,
    filter: String,
    sort: (SortKey, bool),
    job: Option<ScanJob>,
    status: String,
    progress: f32,
    error: Option<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let suggestions = scanner::suggested_networks();
        let mut app = App {
            net_input: suggestions[0].clone(),
            suggestions,
            local_ip: scanner::local_ip().map(|i| i.to_string()).unwrap_or_else(|| "—".into()),
            hosts: Vec::new(),
            scanned_once: false,
            show_all: false,
            watch: false,
            watch_secs: 10,
            next_watch: None,
            seen: None,
            new_ips: HashSet::new(),
            filter: String::new(),
            sort: (SortKey::Ip, false),
            job: None,
            status: "準備就緒，按「開始掃描」".into(),
            progress: 0.0,
            error: None,
        };
        // 參數：--autoscan 開啟後立即掃描；--net 192.168.2.0/24 指定網段
        let args: Vec<String> = std::env::args().collect();
        if let Some(i) = args.iter().position(|a| a == "--net") {
            if let Some(n) = args.get(i + 1) {
                app.net_input = n.clone();
            }
        }
        if args.iter().any(|a| a == "--autoscan") {
            app.start_scan();
        }
        app
    }

    fn scanning(&self) -> bool {
        self.job.is_some()
    }

    // ------------------------------------------------------------ 掃描控制
    fn start_scan(&mut self) {
        if self.scanning() {
            return;
        }
        let nets: Vec<Network> = match scanner::parse_networks(&self.net_input) {
            Ok(n) => n,
            Err(e) => {
                self.error = Some(e);
                self.watch = false;
                return;
            }
        };
        let prog = Arc::new(Progress::default());
        let p2 = prog.clone();
        let handle = std::thread::spawn(move || scanner::scan(&nets, &p2));
        self.next_watch = None;
        self.progress = 0.0;
        self.status = format!("掃描 {} …", self.net_input.trim());
        self.job = Some(ScanJob { prog, handle, started: Instant::now() });
    }

    fn stop_scan(&mut self) {
        self.watch = false;
        self.next_watch = None;
        if let Some(job) = &self.job {
            job.prog.cancel.store(true, Ordering::Relaxed);
            self.status = "正在停止…".into();
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(job) = &self.job {
            let p = &job.prog;
            let (phase, done, total) = (
                p.phase.load(Ordering::Relaxed),
                p.done.load(Ordering::Relaxed),
                p.total.load(Ordering::Relaxed).max(1),
            );
            if !p.cancel.load(Ordering::Relaxed) {
                match phase {
                    1 => {
                        self.progress = done as f32 / total as f32 * 0.7;
                        self.status = format!("步驟 1/2　偵測存活主機　{done} / {total}");
                    }
                    2 => {
                        self.progress = 0.7 + done as f32 / total as f32 * 0.3;
                        self.status = format!("步驟 2/2　查詢主機名稱與辨識裝置　{done} / {total}");
                    }
                    _ => {}
                }
            }
            if job.handle.is_finished() {
                let job = self.job.take().unwrap();
                let took = job.started.elapsed().as_secs_f32();
                match job.handle.join() {
                    Ok(Some(hosts)) => self.scan_done(ctx, hosts, took),
                    Ok(None) => {
                        self.progress = 0.0;
                        self.status = "已停止掃描".into();
                    }
                    Err(_) => {
                        self.progress = 0.0;
                        self.status = "掃描失敗".into();
                        self.error = Some("掃描執行緒發生錯誤".into());
                    }
                }
            } else {
                ctx.request_repaint_after(Duration::from_millis(60));
            }
        }

        // 監看模式：時間到就重掃
        if self.watch && !self.scanning() {
            match self.next_watch {
                Some(t) if Instant::now() >= t => self.start_scan(),
                Some(t) => ctx.request_repaint_after(t - Instant::now()),
                None => {}
            }
        }
    }

    fn scan_done(&mut self, ctx: &egui::Context, hosts: Vec<Host>, took: f32) {
        let ips: HashSet<Ipv4Addr> = hosts.iter().map(|h| h.ip).collect();
        if self.watch {
            match &mut self.seen {
                None => {
                    self.new_ips.clear();
                    self.seen = Some(ips);
                }
                Some(seen) => {
                    let fresh: HashSet<Ipv4Addr> = ips.difference(seen).copied().collect();
                    self.new_ips.retain(|ip| ips.contains(ip));
                    self.new_ips.extend(fresh.iter().copied());
                    seen.extend(ips);
                    if !fresh.is_empty() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                            egui::UserAttentionType::Informational,
                        ));
                    }
                }
            }
        } else {
            self.new_ips.clear();
        }
        self.hosts = hosts;
        self.scanned_once = true;
        self.progress = 1.0;

        let mut s = format!("完成　{}　存活 {} 台，耗時 {:.1} 秒", now_hms(), self.hosts.len(), took);
        if !self.new_ips.is_empty() {
            let mut v: Vec<_> = self.new_ips.iter().copied().collect();
            v.sort();
            let list: Vec<String> = v.iter().map(|i| i.to_string()).collect();
            s += &format!("　★ 新出現：{}", list.join(", "));
        }
        if self.watch {
            s += &format!("　（監看中，{} 秒後重掃）", self.watch_secs);
            self.next_watch = Some(Instant::now() + Duration::from_secs(self.watch_secs as u64));
        }
        self.status = s;
    }

    // ------------------------------------------------------------ 資料
    fn visible(&self) -> Vec<Host> {
        let f = self.filter.trim().to_lowercase();
        let mut v: Vec<Host> = self
            .hosts
            .iter()
            .filter(|h| self.show_all || !h.kind.is_empty() || self.new_ips.contains(&h.ip))
            .filter(|h| {
                f.is_empty()
                    || format!("{} {} {} {}", h.ip, h.hostname, h.mac, h.kind).to_lowercase().contains(&f)
            })
            .cloned()
            .collect();
        let (key, rev) = self.sort;
        let empty_last = |a: &str, b: &str| (a.is_empty(), a.to_lowercase()).cmp(&(b.is_empty(), b.to_lowercase()));
        v.sort_by(|a, b| match key {
            SortKey::Ip => a.ip.cmp(&b.ip),
            SortKey::Hostname => empty_last(&a.hostname, &b.hostname),
            SortKey::Kind => empty_last(&a.kind, &b.kind),
            SortKey::Confidence => a.confidence.cmp(&b.confidence),
            SortKey::Mac => empty_last(&a.mac, &b.mac),
            SortKey::Reason => empty_last(&a.reason, &b.reason),
        });
        if rev {
            v.reverse();
        }
        v
    }

    fn count(&self, c: Category) -> usize {
        self.hosts.iter().filter(|h| h.category() == c).count()
    }

    fn export_csv(&mut self) {
        let rows = self.visible();
        if rows.is_empty() {
            self.status = "目前沒有資料可匯出".into();
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV 檔", &["csv"])
            .set_file_name(format!("edgescout_{}.csv", now_stamp()))
            .save_file()
        else {
            return;
        };
        let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        let mut out = String::from("\u{FEFF}ip,hostname,type,confidence,mac,reason,ssh\r\n");
        for h in &rows {
            out += &[
                q(&h.ip.to_string()),
                q(&h.hostname),
                q(&h.kind),
                q(h.confidence.label()),
                q(&h.mac),
                q(&h.reason),
                q(&h.ssh),
            ]
            .join(",");
            out += "\r\n";
        }
        match std::fs::write(&path, out) {
            Ok(_) => self.status = format!("已匯出 {} 筆：{}", rows.len(), path.display()),
            Err(e) => self.error = Some(format!("匯出失敗：{e}")),
        }
    }

    // ------------------------------------------------------------ 介面
    fn ui_header(&self, ui: &mut egui::Ui) {
        egui::Panel::top("header")
            .frame(Frame::new().fill(HEADER).inner_margin(Margin::symmetric(24, 14)))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    draw_logo(ui, 28.0);
                    ui.add_space(4.0);
                    ui.label(RichText::new("EdgeScout").size(24.0).strong().color(Color32::WHITE));
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("快速找出區網中的 Raspberry Pi 與 NVIDIA Jetson")
                            .size(14.0)
                            .color(HEADER_SUB),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format!("本機 {}", self.local_ip)).size(13.0).color(HEADER_SUB));
                    });
                });
            });
    }

    fn ui_controls(&mut self, ui: &mut egui::Ui) {
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("掃描網段").size(12.5).color(MUTED));
            ui.horizontal(|ui| {
                let busy = self.scanning();
                ui.add_enabled_ui(!busy, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.net_input)
                            .desired_width(250.0)
                            .margin(Margin::symmetric(8, 6)),
                    );
                    egui::ComboBox::from_id_salt("nets")
                        .selected_text("")
                        .width(18.0)
                        .show_ui(ui, |ui| {
                            for s in self.suggestions.clone() {
                                if ui.selectable_label(self.net_input == s, &s).clicked() {
                                    self.net_input = s;
                                }
                            }
                        });
                });
                ui.add_space(8.0);
                if colored_button(ui, "開始掃描", ACCENT, !busy).clicked() {
                    self.start_scan();
                }
                let can_stop = busy || self.next_watch.is_some();
                if colored_button(ui, "停止", DANGER, can_stop).clicked() {
                    self.stop_scan();
                }
                ui.add_space(14.0);
                ui.checkbox(&mut self.show_all, "顯示所有主機");
                ui.add_space(8.0);
                if ui.checkbox(&mut self.watch, "監看模式，每").changed() {
                    if self.watch {
                        self.seen = None;
                        self.new_ips.clear();
                        self.start_scan();
                    } else {
                        self.next_watch = None;
                    }
                }
                ui.add(egui::DragValue::new(&mut self.watch_secs).range(5..=300).suffix(" 秒"));
                ui.label("重掃");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if colored_button(ui, "匯出 CSV", SLATE, true).clicked() {
                        self.export_csv();
                    }
                });
            });
            ui.label(
                RichText::new("可輸入多個網段，用逗號分隔，例如 192.168.1.0/24, 192.168.2.0/24")
                    .size(11.5)
                    .color(MUTED),
            );
        });
    }

    fn ui_stats(&self, ui: &mut egui::Ui) {
        let dash = !self.scanned_once;
        let val = |n: usize| if dash { "—".to_string() } else { n.to_string() };
        let items = [
            ("存活主機", val(self.hosts.len()), ACCENT),
            ("Raspberry Pi", val(self.count(Category::Pi)), PI),
            ("NVIDIA Jetson", val(self.count(Category::Jetson)), JETSON),
            ("疑似單板電腦", val(self.count(Category::Maybe)), MAYBE),
        ];
        ui.columns(4, |cols| {
            for (ui, (title, value, color)) in cols.iter_mut().zip(items) {
                let r = card().inner_margin(Margin { left: 18, right: 12, top: 10, bottom: 10 }).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(value).size(28.0).strong().color(color));
                    ui.label(RichText::new(title).size(12.5).color(MUTED));
                });
                let rect = r.response.rect;
                let bar = egui::Rect::from_min_size(rect.min, Vec2::new(4.0, rect.height()));
                ui.painter().rect_filled(bar, CornerRadius { nw: 6, sw: 6, ne: 0, se: 0 }, color);
            }
        });
    }

    fn ui_progress(&self, ui: &mut egui::Ui) {
        ui.label(RichText::new(&self.status).size(12.5).color(MUTED));
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::ProgressBar::new(self.progress)
                    .desired_width(ui.available_width() - 56.0)
                    .desired_height(12.0)
                    .fill(ACCENT)
                    .corner_radius(CornerRadius::same(6))
                    .animate(self.scanning()),
            );
            ui.label(RichText::new(format!("{:.0}%", self.progress * 100.0)).size(13.5).strong());
        });
    }

    fn ui_table(&mut self, ui: &mut egui::Ui) {
        let rows = self.visible();
        let mut action: Option<RowAction> = None;

        card().inner_margin(Margin::same(0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_height(ui.available_height());

            // 篩選列 + 圖例
            Frame::new().inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("搜尋").size(13.0).color(MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("篩選 IP / 名稱 / MAC")
                            .desired_width(240.0)
                            .margin(Margin::symmetric(8, 5)),
                    );
                    ui.label(RichText::new("雙擊複製 IP，右鍵更多功能").size(12.0).color(MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        for (txt, bg) in [("新出現", NEW_BG), ("疑似", MAYBE_BG), ("Jetson", JETSON_BG), ("樹莓派", PI_BG)] {
                            Frame::new()
                                .fill(bg)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(8, 2))
                                .show(ui, |ui| ui.label(RichText::new(txt).size(11.5).color(TEXT)));
                        }
                    });
                });
            });

            if rows.is_empty() {
                let msg = if !self.scanned_once {
                    "尚無資料\n\n選擇網段後按「開始掃描」"
                } else {
                    "沒有符合的裝置\n\n可勾選「顯示所有主機」查看全部"
                };
                ui.centered_and_justified(|ui| {
                    ui.label(RichText::new(msg).size(16.0).color(HEADER_SUB));
                });
                return;
            }

            let cols: [(&str, SortKey); 6] = [
                ("IP 位址", SortKey::Ip),
                ("主機名稱", SortKey::Hostname),
                ("類型", SortKey::Kind),
                ("可信度", SortKey::Confidence),
                ("MAC 位址", SortKey::Mac),
                ("辨識依據", SortKey::Reason),
            ];
            let mut clicked_sort = None;

            TableBuilder::new(ui)
                .striped(false)
                .sense(Sense::click())
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::exact(140.0))
                .column(Column::initial(210.0).resizable(true).clip(true))
                .column(Column::initial(240.0).resizable(true).clip(true))
                .column(Column::exact(64.0))
                .column(Column::exact(160.0))
                .column(Column::remainder().clip(true))
                .header(32.0, |mut header| {
                    for (title, key) in cols {
                        header.col(|ui| {
                            ui.painter().rect_filled(cell_rect(ui), 0.0, HEAD_BG);
                            let arrow = if self.sort.0 == key { if self.sort.1 { " ▼" } else { " ▲" } } else { "" };
                            let b = egui::Button::new(
                                RichText::new(format!("{title}{arrow}")).size(12.5).strong().color(MUTED),
                            )
                            .frame(false);
                            if ui.add(b).clicked() {
                                clicked_sort = Some(key);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(32.0, rows.len(), |mut row| {
                        let h = &rows[row.index()];
                        let is_new = self.new_ips.contains(&h.ip);
                        let bg = if is_new {
                            NEW_BG
                        } else {
                            match h.category() {
                                Category::Pi => PI_BG,
                                Category::Jetson => JETSON_BG,
                                Category::Maybe => MAYBE_BG,
                                Category::Other => CARD,
                            }
                        };
                        let ip_text = if is_new { format!("★ {}", h.ip) } else { h.ip.to_string() };
                        let conf_color = match h.confidence {
                            Confidence::High => Color32::from_rgb(0x15, 0x80, 0x3D),
                            Confidence::Mid => Color32::from_rgb(0xB4, 0x53, 0x09),
                            _ => MUTED,
                        };
                        let kind_color = match h.category() {
                            Category::Pi => PI,
                            Category::Jetson => Color32::from_rgb(0x4D, 0x7C, 0x0F),
                            _ => TEXT,
                        };
                        let cells: [(String, Color32, bool); 6] = [
                            (ip_text, TEXT, true),
                            (h.hostname.clone(), TEXT, false),
                            (h.kind.clone(), kind_color, !h.kind.is_empty()),
                            (h.confidence.label().to_string(), conf_color, true),
                            (h.mac.clone(), MUTED, false),
                            (h.reason.clone(), MUTED, false),
                        ];
                        for (text, color, strong) in cells {
                            row.col(|ui| {
                                ui.painter().rect_filled(cell_rect(ui), 0.0, bg);
                                let mut t = RichText::new(text).size(14.0).color(color);
                                if strong {
                                    t = t.strong();
                                }
                                ui.add(egui::Label::new(t).selectable(false).truncate());
                            });
                        }
                        let resp = row.response();
                        if resp.double_clicked() {
                            action = Some(RowAction::Copy(h.ip.to_string()));
                        }
                        resp.context_menu(|ui| {
                            ui.set_min_width(180.0);
                            let mut item = |ui: &mut egui::Ui, label: &str, a: RowAction| {
                                if ui.button(label).clicked() {
                                    action = Some(a);
                                    ui.close();
                                }
                            };
                            item(ui, "複製 IP", RowAction::Copy(h.ip.to_string()));
                            if !h.hostname.is_empty() {
                                item(ui, "複製主機名稱", RowAction::Copy(h.hostname.clone()));
                            }
                            if !h.mac.is_empty() {
                                item(ui, "複製 MAC", RowAction::Copy(h.mac.clone()));
                            }
                            item(ui, "複製 SSH 指令", RowAction::Copy(format!("ssh {}", h.ip)));
                            ui.separator();
                            item(ui, "以瀏覽器開啟 http://IP", RowAction::OpenWeb(h.ip));
                        });
                    });
                });

            if let Some(key) = clicked_sort {
                self.sort = if self.sort.0 == key { (key, !self.sort.1) } else { (key, false) };
            }
        });

        match action {
            Some(RowAction::Copy(text)) => {
                ui.ctx().copy_text(text.clone());
                self.status = format!("已複製：{text}");
            }
            Some(RowAction::OpenWeb(ip)) => open_url(&format!("http://{ip}")),
            None => {}
        }
    }

    fn ui_error(&mut self, ctx: &egui::Context) {
        let Some(msg) = self.error.clone() else { return };
        let mut open = true;
        egui::Window::new("⚠ 錯誤")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.label(RichText::new(msg).size(14.0));
                ui.add_space(10.0);
                if colored_button(ui, "確定", ACCENT, true).clicked() {
                    self.error = None;
                }
            });
        if !open {
            self.error = None;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);

        self.ui_header(ui);
        egui::Panel::bottom("footer")
            .frame(Frame::new().fill(BG).inner_margin(Margin::symmetric(22, 6)))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "提示：MAC 只有在同一個區網 (VLAN) 內才查得到；認不出的板子可開「監看模式」後重新上電，標黃色的就是它。",
                    )
                    .size(11.5)
                    .color(MUTED),
                );
            });
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(Margin::symmetric(20, 16)))
            .show(ui, |ui| {
                self.ui_controls(ui);
                ui.add_space(12.0);
                self.ui_stats(ui);
                ui.add_space(12.0);
                self.ui_progress(ui);
                ui.add_space(12.0);
                self.ui_table(ui);
            });
        self.ui_error(&ctx);
    }
}

// ---------------------------------------------------------------- 輔助

/// 標題列 logo：藍色晶片 + 莓果紅 / NVIDIA 綠兩點（與 exe 圖示一致）
fn draw_logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let pin = Color32::from_rgb(0x94, 0xA3, 0xB8);
    let chip = rect.shrink(size * 0.2);
    for i in 0..3 {
        let t = chip.left() + chip.width() * (0.2 + 0.3 * i as f32);
        let s = chip.top() + chip.height() * (0.2 + 0.3 * i as f32);
        let w = size * 0.05;
        let l = size * 0.12;
        p.line_segment([egui::pos2(t, chip.top() - l), egui::pos2(t, chip.top())], Stroke::new(w, pin));
        p.line_segment([egui::pos2(t, chip.bottom()), egui::pos2(t, chip.bottom() + l)], Stroke::new(w, pin));
        p.line_segment([egui::pos2(chip.left() - l, s), egui::pos2(chip.left(), s)], Stroke::new(w, pin));
        p.line_segment([egui::pos2(chip.right(), s), egui::pos2(chip.right() + l, s)], Stroke::new(w, pin));
    }
    p.rect_filled(chip, CornerRadius::same(3), ACCENT);
    let c = chip.center();
    let r = size * 0.08;
    p.circle_filled(c - Vec2::new(r * 1.2, 0.0), r, PI);
    p.circle_filled(c + Vec2::new(r * 1.2, 0.0), r, JETSON);
}

fn card() -> Frame {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(16, 12))
}

/// 儲存格背景要填滿欄間距，避免出現白色縫隙
fn cell_rect(ui: &egui::Ui) -> egui::Rect {
    let sp = ui.spacing().item_spacing;
    ui.max_rect().expand2(Vec2::new(sp.x * 0.5 + 0.5, sp.y * 0.5 + 0.5))
}

fn colored_button(ui: &mut egui::Ui, text: &str, color: Color32, enabled: bool) -> egui::Response {
    let fill = if enabled { color } else { DISABLED };
    let b = egui::Button::new(RichText::new(text).size(14.0).strong().color(Color32::WHITE))
        .fill(fill)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(6))
        .min_size(Vec2::new(0.0, 34.0));
    let r = ui.add_enabled(enabled, b);
    if enabled { r.on_hover_cursor(egui::CursorIcon::PointingHand) } else { r }
}

fn open_url(url: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let (op, file) = (w("open"), w(url));
        ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL);
    }
}

fn local_time() -> (u64, u64, u64, String) {
    // 不引入時間套件：以 UTC+8（台灣）換算
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        + 8 * 3600;
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    // 日期（civil from days）
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if mo <= 2 { 1 } else { 0 };
    (h, m, s, format!("{y:04}{mo:02}{d:02}"))
}

fn now_hms() -> String {
    let (h, m, s, _) = local_time();
    format!("{h:02}:{m:02}:{s:02}")
}

fn now_stamp() -> String {
    let (h, m, s, date) = local_time();
    format!("{date}_{h:02}{m:02}{s:02}")
}

fn setup_style(ctx: &egui::Context) {
    // 中文字型：微軟正黑體（找不到時改用其他系統字型）
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msjh.ttc",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\mingliu.ttc",
    ];
    if let Some(bytes) = candidates.iter().find_map(|p| std::fs::read(p).ok()) {
        fonts.font_data.insert("cjk".into(), Arc::new(FontData::from_owned(bytes)));
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "cjk".into());
        fonts.families.entry(FontFamily::Monospace).or_default().push("cjk".into());
    }
    ctx.set_fonts(fonts);

    let mut style = (*ctx.global_style()).clone();
    style.visuals = egui::Visuals::light();
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = CARD;
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.selection.bg_fill = Color32::from_rgb(0xDB, 0xEA, 0xFE);
    style.visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    style.visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    style.visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    style.visuals.widgets.active.corner_radius = CornerRadius::same(6);
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(14.0, 6.0);
    style.spacing.interact_size.y = 30.0;
    for (ts, size) in [
        (egui::TextStyle::Body, 14.5),
        (egui::TextStyle::Button, 14.5),
        (egui::TextStyle::Small, 12.0),
        (egui::TextStyle::Heading, 22.0),
        (egui::TextStyle::Monospace, 14.0),
    ] {
        if let Some(f) = style.text_styles.get_mut(&ts) {
            f.size = size;
        }
    }
    ctx.set_global_style(style);
}

fn main() -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/app.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(format!("EdgeScout 邊緣裝置偵察器  v{VERSION}"))
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([920.0, 560.0]);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    eframe::run_native(
        "EdgeScout",
        eframe::NativeOptions { viewport, ..Default::default() },
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

# EdgeScout 邊緣裝置偵察器

> 在海量 IP 中，幾秒鐘找出你的 Raspberry Pi 與 NVIDIA Jetson。

檢修單板電腦時，不必再接螢幕、鍵盤、滑鼠去查 IP。
只要筆電和板子在同一個區網，開啟 EdgeScout 按一下「開始掃描」，就能列出區網中所有的樹莓派與 Jetson，並附上 IP、主機名稱與 MAC。

## ⬇️ 下載

**[下載 EdgeScout.exe（最新版）](https://github.com/YisrealHung/EdgeScout/releases/latest/download/EdgeScout.exe)**

單一執行檔，免安裝。歷次版本與更新說明請見 [Releases](https://github.com/YisrealHung/EdgeScout/releases)。

---

## 功能特色

### 🔍 自動辨識單板電腦
從各種名稱、MAC 位址的海量清單中，自動標出哪幾台是單板電腦：

- **Raspberry Pi**：全系列，包含 Pi 3 / 4 / 5、CM4 / CM5，有線與 WiFi 都認得出來
- **NVIDIA Jetson**：Nano、Xavier、Orin NX / Nano / AGX 等
- **第三方載板上的 Jetson**：Seeed reComputer、Auvidea、Connect Tech、研華 Advantech
- 其他跑 Debian / Ubuntu 的 Linux 主機會標為「疑似」，方便進一步確認

### 🎯 多重線索交叉判斷，附可信度
每台裝置會標示**可信度（高 / 中 / 低）**和**辨識依據**，讓你知道判斷是怎麼來的：

| 線索 | 可信度 | 說明 |
|---|---|---|
| 網卡製造商（MAC 前綴） | 高 | 官方網卡出廠就固定，改主機名稱也認得出來 |
| 主機名稱 | 中 | 例如 `raspberrypi.local`、`jetson-orin.local` |
| 載板廠商 MAC | 中 / 低 | 搭配系統資訊提升可信度 |
| SSH 系統資訊 | 低 | Debian / Ubuntu 作為輔助線索 |

- 會自動排除 VMware、Hyper-V 等虛擬機，避免誤判
- 即使板子的防火牆擋掉 ping，一樣找得到

### 📛 抓得到真正的主機名稱
同時使用 mDNS（`xxx.local`）、DNS 與 NetBIOS 三種方式查詢，比一般 IP 掃描工具更容易拿到裝置的實際名稱。

### ⚡ 快速掃描，進度一目了然
- 一個 /24 網段（254 個位址）約 **10 秒**掃完
- 進度條分兩個階段顯示：「偵測存活主機」→「查詢名稱與辨識裝置」
- 掃描途中可隨時按「停止」

### 👁️ 監看模式：找出認不出來的板子
遇到換過網卡、改過名稱，怎樣都認不出來的板子時：

1. 勾選「監看模式」，EdgeScout 會每隔幾秒自動重掃
2. 把目標板子斷電後重新上電
3. 新出現的裝置會**標成黃色並加上 ★**，工作列圖示也會閃爍提醒

### 📊 清楚的結果介面
- 頂部統計卡片：存活主機數、樹莓派、Jetson、疑似單板電腦各有幾台
- 依類型上色：**粉紅** = 樹莓派、**綠** = Jetson、**米黃** = 疑似、**黃** = 新出現
- 點欄位標題即可排序，搜尋框可即時篩選 IP / 名稱 / MAC
- 勾選「顯示所有主機」可查看網段內的全部裝置

### 🖱️ 檢修常用操作，一鍵完成
- **雙擊**任一列：複製 IP
- **右鍵選單**：複製 IP / 主機名稱 / MAC、複製 `ssh` 指令、用瀏覽器開啟裝置網頁
- **匯出 CSV**：保存掃描結果，Excel 可直接開啟（不會亂碼）

### 🌐 多網段支援
- 自動偵測本機所在網段，下拉選單可切換多張網卡的網段
- 可同時掃描多個網段，例如 `192.168.1.0/24, 192.168.2.0/24`

### 📦 免安裝，帶著就能用
- 單一執行檔，約 5.5 MB
- 不需要安裝 Python 或任何執行環境，複製到隨身碟就能在任何 Windows 電腦上使用
- 掃描時不會跳出命令列視窗

---

## 快速開始

1. 從 [Releases](https://github.com/YisrealHung/EdgeScout/releases/latest) 下載 `EdgeScout.exe`，雙擊執行
2. 確認「掃描網段」是板子所在的網段
3. 按「開始掃描」
4. 在結果中找到你的板子，雙擊複製 IP，即可 `ssh` 連線

### 啟動參數

可以建立捷徑並加上參數：

```powershell
EdgeScout.exe --autoscan                          # 開啟後立即掃描
EdgeScout.exe --net 192.168.2.0/24 --autoscan     # 指定網段並立即掃描
```

---

## 使用小技巧

- **Jetson 用 USB 直連**：用 USB 線接上 Jetson 的 device port，可直接 `ssh 使用者@192.168.55.1`，連掃描都不用。
- **不同 VLAN 的板子**：跨網段時查不到 MAC，辨識只能靠主機名稱與系統資訊，建議在板子所在的網段內執行。
- **事先命名，日後省事**：燒錄系統時把主機名稱設成好認的格式（如 `rpi-line-a-01`、`jetson-qc-03`），之後在 EdgeScout 裡一眼就能找到，也可以直接 `ssh rpi-line-a-01.local`。
- **第一次在新電腦開啟**：若 Windows SmartScreen 跳出提示，按「其他資訊」→「仍要執行」即可。

---

## 系統需求

- Windows 10 / 11（64 位元）
- 與目標裝置位於同一個區網（辨識 MAC 需要同一個 VLAN）

---

## 從原始碼建置

原始碼位於 [`edgescout/`](edgescout/)，使用 Rust 與 egui 開發。

```powershell
cd edgescout
cargo test --release      # 執行單元測試
cargo build --release     # 產生 target\release\EdgeScout.exe
```

需要 Rust（`stable-x86_64-pc-windows-gnu`）與 `windres`（嵌入圖示用，MinGW / WinLibs 內附）。
要新增其他載板廠商的 MAC 前綴，編輯 [`edgescout/src/scanner.rs`](edgescout/src/scanner.rs) 中的 `CARRIER_OUIS` 後重新建置即可。

---

## 關於

本專案由 **Claude Opus 5.5**（Anthropic）協助設計與開發，使用 Claude Code 建構。

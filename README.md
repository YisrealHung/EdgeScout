# EdgeScout

Windows 上用來找區網內 Raspberry Pi 和 NVIDIA Jetson 的小工具。

板子裝好系統、接上網路後，常常不知道它拿到哪個 IP，只好接螢幕和鍵盤進去查。EdgeScout 會掃描整個網段，把樹莓派和 Jetson 挑出來，列出 IP、主機名稱和 MAC，在筆電上就能查到。

## 下載

[EdgeScout.exe（最新版）](https://github.com/YisrealHung/EdgeScout/releases/latest/download/EdgeScout.exe)

單一執行檔，不用安裝。舊版本在 [Releases](https://github.com/YisrealHung/EdgeScout/releases)。

## 使用方式

1. 執行 `EdgeScout.exe`
2. 確認掃描網段（預設是本機所在的網段）
3. 按「開始掃描」

/24 網段大約 10 秒掃完。結果中樹莓派是粉紅色、Jetson 是綠色、可能是單板電腦但不確定的是米黃色。

雙擊一列會複製 IP，右鍵可以複製主機名稱、MAC 或 `ssh` 指令。

## 功能

### 辨識方式

每台裝置會標出判斷依據和可信度：

| 依據 | 可信度 | 說明 |
|---|---|---|
| MAC 位址前綴 | 高 | Raspberry Pi 與 NVIDIA 的網卡有固定的製造商前綴，改了主機名稱也認得出來 |
| 主機名稱 | 中 | 例如 `raspberrypi.local`、`jetson-orin.local` |
| 載板的 MAC 前綴 | 中 / 低 | Jetson 裝在第三方載板上時，MAC 會是載板廠的，另外建了一份對照表 |
| SSH 登入訊息 | 低 | 看到 Debian 或 Ubuntu 時當作參考 |

VMware、Hyper-V 這類虛擬機會排除，不會被誤認成 Jetson。板子的防火牆擋掉 ping 也找得到，因為同網段是用 ARP 偵測。

主機名稱會同時查 mDNS（`.local`）、DNS 和 NetBIOS，所以比一般 IP 掃描工具容易拿到名稱。

### 監看模式

有些板子換過網卡或改過名稱，怎樣都認不出來。這時可以勾選「監看模式」，程式會每隔幾秒重掃一次。把板子重新上電，新出現的那台會標黃色並加上 ★，工作列圖示也會閃一下。

### 其他

- 點欄位標題可以排序，搜尋框可以用 IP、名稱或 MAC 篩選
- 勾選「顯示所有主機」會列出網段內全部的裝置，不只單板電腦
- 可以一次掃多個網段，用逗號分隔，例如 `192.168.1.0/24, 192.168.2.0/24`
- 結果可以匯出成 CSV，用 Excel 開啟不會亂碼
- 掃描中可以隨時停止

### 啟動參數

```powershell
EdgeScout.exe --autoscan                          # 開啟後直接開始掃描
EdgeScout.exe --net 192.168.2.0/24 --autoscan     # 指定網段
```

可以做成桌面捷徑，點了就開始掃。

## 注意事項

- 要查到 MAC，電腦必須和板子在同一個網段（同一個 VLAN）。跨網段只能靠主機名稱和 SSH 訊息判斷，準確度會差很多。
- Jetson 用 USB 線接電腦時，預設可以直接 `ssh 使用者@192.168.55.1`，不需要掃描。
- 燒錄系統時把主機名稱設成好認的格式（例如 `rpi-line-a-01`），之後找起來比較快，也可以直接 `ssh rpi-line-a-01.local`。
- exe 沒有數位簽章，第一次執行時 Windows 可能會跳出 SmartScreen 警告，按「其他資訊」→「仍要執行」即可。

## 系統需求

Windows 10 / 11，64 位元。

## 建置

原始碼在 [`edgescout/`](edgescout/)，用 Rust 和 egui 寫的。

```powershell
cd edgescout
cargo test --release
cargo build --release     # 輸出在 target\release\EdgeScout.exe
```

需要 Rust（`stable-x86_64-pc-windows-gnu`）和 `windres`（嵌入圖示用，MinGW 內附）。

要加其他載板的 MAC 前綴，改 [`edgescout/src/scanner.rs`](edgescout/src/scanner.rs) 裡的 `CARRIER_OUIS`。

## 關於

本專案使用 Claude Opus 5.5 開發。

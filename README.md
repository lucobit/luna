# Insta360 Luna Downloader

无需官方 App、无需手机中转，在 Windows 电脑上直接通过 **蓝牙配对 + Wi-Fi** 把影石 Insta360 Luna Ultra 相机里的照片/视频批量拉取到本地的命令行工具。

> ⚠️ **免责声明**：本工具为第三方非官方作品，与 Insta360（影石创新）无任何关联。通信协议通过合法互操作性研究逆向获得，仅供个人备份自己的拍摄数据使用，请在相机屏幕上明示授权后再连接。实测固件版本为 **v1.2.7**，其他版本未作保证。

**English**: A command-line tool for Windows that downloads photos/videos from your Insta360 Luna Ultra directly over Wi-Fi — BLE pairing (no phone app needed), authorized TCP session, HTTP download with resume support. Unofficial, for personal use with your own camera.

## 特性

- 🎯 **一次配对，永久使用** — BLE 授权身份保存在本地，之后下载不再需要碰相机屏幕
- 📶 **直连相机热点取文件** — 走相机自己的 Wi-Fi（`192.168.42.1:6666`），不依赖云、不依赖官方 App
- ⏯️ **断点续传** — 大视频下载中断后重跑自动续传，已完整下载的文件自动跳过
- 🧰 **零重量级依赖** — 下载脚本纯 Python 标准库；只有配对步骤需要 2 个第三方包
- 🔐 **协议细节自研实现** — UCD2 帧编解码、scheme-3（P-256 ECDH + AES-GCM）加密，参考并致谢 [OpenInstaCine](https://github.com/erik-sutton95/OpenInstaCine) 的公开研究成果

## 环境要求

- Windows 10/11（带蓝牙；其他系统理论可用但未实测）
- Python **3.11+**
- Insta360 Luna Ultra（固件 v1.2.7 实测通过）
- 仅首次配对需要：`pip install -r requirements.txt`

## 快速开始

### 第 1 步：首次配对（只需做一次）

```bash
python luna_pair.py --authorize
```

- 确保相机开机、**手机 App 已断开蓝牙**（同一时刻相机只理一个主人）
- 脚本会自动扫描 → 建立加密会话 → 发起授权，此时**在相机屏幕上点击「允许」**
- 成功后配对身份与相机热点信息保存在 `.luna/` 目录（此目录含敏感凭据，已在 `.gitignore` 中排除，请勿外传）

### 第 2 步：连接相机 Wi-Fi

在电脑的网络列表里连接相机的热点（名称形如 `Luna Ultra xxxx.OSC`）。

> 💡 Windows 小提示：连上相机热点后，系统可能因"热点无互联网"自动跳回你的日常网络导致中途断连。可以在 WLAN 属性里关闭"当此网络不可用时切换到其他网络"，用完记得改回来。

### 第 3 步：下载

```bash
python luna_download.py                     # 全部文件下载至 ./LunaDownloads
python luna_download.py --dir D:\MyPhotos   # 指定保存目录
python luna_download.py --keep-session 120  # 下载完保持授权会话（连续多次下载更方便）
```

下载完成后终端会输出汇总，日志同步写入 `luna_download_log.txt`。

## 工作原理（简述）

```
BLE 配对/授权            TCP 6666 授权会话              HTTP :80
luna_pair.py   ──身份──► luna_download.py ──文件列表──► 逐文件下载(支持 Range)
                     UCD2 帧 + protobuf 子集 + scheme-3 加密
```

1. `luna_pair.py` 通过 BLE（GATT 服务 `0000be80-...`）与相机完成 P-256 密钥交换，获得相机批准的授权身份（UUID）；
2. `luna_download.py` 携带该身份连接相机 TCP 6666 建立授权会话，用 cmd 13/38 列出 `/DCIM/` 下的媒体路径；
3. 按路径经 HTTP 下载，固件 v1.2.7 的媒体位于 SD 卡，路径前缀为 `/storage_external`（旧固件为 `/storage_internal`，脚本会自动尝试两者）。

## 常见问题

| 现象 | 处理 |
|---|---|
| 扫描不到相机蓝牙 | 确认相机开机且手机 App 已断开；部分适配器需先打开系统蓝牙开关 |
| 提示 `cmd ... 返回 401/拒绝` | 授权未生效或已过期，重跑 `python luna_pair.py --authorize` 并在相机屏点允许 |
| HTTP 404 | 固件路径前缀不同，脚本已自动切换 `/storage_external` 与空前缀；若仍 404 请核对固件版本 |
| 下载到一半断 | 直接重跑同一命令，已下部分自动续传 |
| 连热点后立刻掉线 | 见上文 Windows 自动切换网络的提示 |

## 文件结构

```
insta360-luna-downloader/
├── luna_pair.py        # BLE 配对与授权（首次运行一次）
├── luna_download.py    # 批量下载器（含断点续传）
├── luna_lib.py         # UCD2 协议库：帧编解码 / protobuf 子集 / scheme-3 加密
├── requirements.txt    # bleak + cryptography（仅配对需要）
└── .gitignore          # 已排除 .luna/ 凭据目录与下载产物
```

## 致谢

- [OpenInstaCine](https://github.com/erik-sutton95/OpenInstaCine) — UCD2/luna_wire 协议研究的基础参考，本项目的校验算法与其实现经抓包比对一致。

## License

[MIT](LICENSE) — 可自由使用、修改、再分发，保留版权信息即可。

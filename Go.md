專案目標：無痕 P2P 加密通訊系統

本專案旨在開發一個完全排除網際網路（Internet）與中央伺服器的通訊工具。透過物理近場通訊與揮發性記憶體管理，達成通訊軌跡零留存。

技術棧配置（Technical Stack）

跨平台邏輯層：使用 Kotlin 多平台處理核心業務邏輯。包含雙重棘輪演算法（Double Ratchet Algorithm）、封包序列化（Serialization）以及金鑰衍生函數（Key Derivation Function, KDF）。

iOS 原生層：

介面：使用 SwiftUI 構建，遵循人機介面指南（Human Interface Guidelines）以達成原生磨砂感與流暢動畫。

傳輸：使用多點連線框架（Multipeer Connectivity Framework），整合藍牙與點對點 Wi-Fi。

硬體安全：利用安全隔區（Secure Enclave）進行根金鑰的非對稱加密保護。

Android 原生層：

介面：使用 Jetpack Compose。

傳輸：使用附近連線 API（Nearby Connections API）。

硬體安全：利用 Android 密鑰庫系統（Android Keystore System）。

核心安全機制設計

1. 初始種子與自定義檔案格式（.cryptlink）

離線分發：用戶需預先建立一個 .cryptlink 檔案。這是一個二進位封裝檔案，包含 256 位元的隨機初始熵（Initial Entropy）與鹽值（Salt）。

預共享金鑰棘輪（PSK Ratchet）：通訊不依賴公鑰基礎設施（PKI）。雙方讀取同一份檔案後，系統將以此為基礎滾動產生金鑰。未持有該物理檔案的第三方，即便截獲流量，也只能看到完全隨機的雜訊。

2. 揮發性記憶體管理（Volatile Memory Management）

純記憶體儲存：訊息僅存於隨機存取記憶體（RAM）的滾動隊列（Rolling Queue）中。

嚴格限制：最大僅顯示 3 條最新訊息，當第 4 條訊息到達時，最舊的訊息將被顯式覆蓋（Explicitly Overwritten）而不僅是釋放引用。

防止交換（Anti-Swap）：在側載模式下嘗試調用 mlock() 鎖定記憶體頁面，防止作業系統將敏感資料寫入磁碟的交換檔。

3. 前向安全性與未來安全性（Forward & Future Secrecy）

每步更新：每傳送或接收一個封包，金鑰鏈就會根據雜湊棘輪（Hash Ratchet）向前推進一步，舊金鑰立即從記憶體中刪除且無法恢復。

功能架構與通訊流程

1. 設備發現與連線

透過藍牙低功耗（Bluetooth Low Energy）廣播隨機生成的臨時識別碼。

持有相同 .cryptlink 檔案的設備在偵測到特定雜湊特徵後，自動發起連線請求。

2. 訊息交換

封包封裝：包含加密訊息體、遞增序號（Sequence Number）以及訊息驗證碼（MAC）。

重放攻擊（Replay Attack）防禦：接收端會比對序號，拒絕任何已處理過或序號倒退的封包。

3. 生命週期銷毀

偵測到應用程式進入後台或被終止時，立即觸發「零填充（Zero-fill）」程序，將所有存放金鑰與訊息的記憶體區塊填入零值。

實施風險與邊界崩潰分析

1. 心理學視角：安全感的虛警

使用者可能會因為「無痕」而過度信任環境。然而，物理層面的螢幕翻拍（Screen Capture）是任何加密技術都無法阻擋的。本系統應加入截圖偵測警示，並在偵測到截圖後立即清空所有記憶體訊息。

2. 商業與運維：分發的護城河

由於無伺服器，本 App 無法透過傳統商店更新。這會導致兩端版本不一致時（例如加密算法微調），通訊將發生不可逆的中斷。維運上需建立一套基於藍牙的「版本同步提示」機制。

3. 機器學習：流量特徵外洩

雖然內容無法解密，但封包的發射頻率與大小可能被 AI 模型側寫出特定的對話節奏。

對策：實施流量整形（Traffic Shaping），在閒置時間隨機發送填充封包（Padding），混淆真實的通訊行為。

後續開發階段規劃

階段一：核心加密庫封裝（KMP）：實作 .cryptlink 解析與 HKDF 金鑰衍生邏輯。

階段二：傳輸層對接：分別開發 iOS MCSession 與 Android NearbyConnections 的適配器。

階段三：揮發性 UI 實作：使用原生語言建構 3 條訊息限制的對話介面。

階段四：極端環境測試：模擬時鐘偏移（Clock Drift）與封包大量遺失下的同步恢復。
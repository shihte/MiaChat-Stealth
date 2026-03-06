import SwiftUI
import CryptoKit
import UniformTypeIdentifiers
import CommonCrypto

struct ContentView: View {
    @StateObject private var manager = MultipeerManager()
    @State private var messageText = ""
    @State private var showFilePicker = false
    @State private var showImagePicker = false
    @State private var showSettings = false
    @State private var cryptlinkLoaded = false
    @State private var alertMsg = ""
    @State private var showAlert = false
    @State private var pendingImageData: Data? = nil   // used by UIImagePickerController bridge
    @State private var previewImage: IdentifiableImage? = nil

    @AppStorage("displayName") private var displayName: String = UIDevice.current.name

    let screenshotPub = NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)
    let backgroundPub = NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)

    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                // Status bar
                HStack {
                    Circle()
                        .fill(manager.connectedPeers.isEmpty ? Color.red : Color.green)
                        .frame(width: 10, height: 10)
                    Text(manager.connectedPeers.isEmpty ? "搜尋中..." : "頻道訊號穩定")
                        .font(.subheadline)
                    Spacer()
                    Text(cryptlinkLoaded ? "🔒 已加密" : "📢 公開頻道")
                        .font(.caption)
                        .foregroundColor(cryptlinkLoaded ? .green : .secondary)
                }
                .padding(.horizontal).padding(.vertical, 8)
                .background(Color(UIColor.secondarySystemBackground))

                Divider()

                // Message list
                ScrollViewReader { proxy in
                    List {
                        ForEach(manager.messages) { msg in
                            if let imgData = msg.imageData, let uiImg = UIImage(data: imgData) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(msg.text).font(.caption).foregroundColor(.secondary)
                                    Image(uiImage: uiImg)
                                        .resizable().scaledToFit()
                                        .frame(maxHeight: 200)
                                        .cornerRadius(8)
                                        .onTapGesture {
                                            previewImage = IdentifiableImage(image: uiImg)
                                        }
                                }
                                .id(msg.id)
                            } else {
                                Text(msg.text).padding(4).id(msg.id)
                            }
                        }
                    }
                    .listStyle(PlainListStyle())
                    .onChange(of: manager.messages.count) { _ in
                        if let last = manager.messages.last {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
                .fullScreenCover(item: $previewImage) { item in
                    ImageDetailView(image: item.image)
                }

                Divider()

                // Input bar
                HStack(spacing: 8) {
                    // Image picker button — uses UIImagePickerController (iOS 14+)
                    Button(action: { showImagePicker = true }) {
                        Image(systemName: "photo")
                            .foregroundColor(.accentColor)
                            .padding(10)
                    }

                    TextField("訊息...", text: $messageText)
                        .padding(10)
                        .background(Color(UIColor.secondarySystemBackground))
                        .cornerRadius(10)

                    Button(action: sendText) {
                        Image(systemName: "paperplane.fill")
                            .foregroundColor(.white)
                            .padding(10)
                            .background(messageText.isEmpty ? Color.gray : Color.accentColor)
                            .cornerRadius(10)
                    }
                    .disabled(messageText.isEmpty)
                }
                .padding(10)
                .background(Color(UIColor.systemBackground))
            }
            .navigationTitle("MiaChat")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(action: { showSettings = true }) {
                        Image(systemName: "gearshape.fill")
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(action: deleteAllTraces) {
                        Image(systemName: "flame.fill").foregroundColor(.red)
                    }
                }
            }
            .sheet(isPresented: $showSettings) { settingsSheet }
            .sheet(isPresented: $showImagePicker) {
                ImagePickerView(imageData: $pendingImageData)
            }
        }
        .onAppear { manager.start() }
        .onDisappear { manager.stop() }
        .onReceive(screenshotPub) { _ in deleteAllTraces() }
        .onReceive(backgroundPub) { _ in deleteAllTraces() }
        .navigationViewStyle(StackNavigationViewStyle())
        .onChange(of: pendingImageData) { data in
            guard let data = data else { return }
            _ = manager.sendImage(data, displayName: displayName)
            let msg = ChatMessage(text: "\(cryptlinkLoaded ? "🔒" : "📢") 已傳送圖片",
                                  imageData: data, isEncrypted: cryptlinkLoaded)
            manager.messages.append(msg)
            if manager.messages.count > MultipeerManager.maxMessages { manager.messages.removeFirst() }
            pendingImageData = nil
        }
        .onOpenURL { url in
            loadCryptlink(from: url)
        }
    }

    // MARK: - Settings sheet
    var settingsSheet: some View {
        NavigationView {
            Form {
                Section(header: Text("顯示名稱")) {
                    TextField("你的名稱", text: $displayName)
                }

                Section(header: Text("加密金鑰")) {
                    HStack {
                        Text(cryptlinkLoaded ? "已載入 (AES-256-GCM)" : "未載入（明文）")
                            .foregroundColor(cryptlinkLoaded ? .green : .orange)
                        Spacer()
                        Button("選擇 .cryptlink") { showFilePicker = true }
                    }
                    if cryptlinkLoaded {
                        Button("移除金鑰") {
                            manager.symmetricKey = nil
                            cryptlinkLoaded = false
                        }
                        .foregroundColor(.red)
                    }
                }

                Section(header: Text("生成新 .cryptlink"), footer: Text("輸入密語可讓雙方用相同密語生成相同金鑰；留空則生成完全隨機金鑰。")) {
                    GeneratorView(onGenerate: { data in
                        // Auto-load the just-generated key
                        manager.symmetricKey = MiaChatCrypto.deriveKey(
                            entropy: Data(data[0..<32]), salt: Data(data[32..<64]))
                        manager.resetSeq()
                        cryptlinkLoaded = true
                    })
                }

                Section(header: Text("安全")) {
                    Button("🔥 刪除所有蹤跡") { deleteAllTraces(); showSettings = false }
                        .foregroundColor(.red)
                }
                
                if !manager.availablePeers.isEmpty {
                    Section(header: Text("附近的頻道"), footer: Text("偵測到公開訊號。點擊按鈕可嘗試建立臨時連線。")) {
                        ForEach(manager.availablePeers, id: \.self) { peer in
                            HStack {
                                Image(systemName: "antenna.radiowaves.left.and.right")
                                    .foregroundColor(.blue)
                                Text("偵測到行動裝置")
                                    .font(.subheadline)
                                Spacer()
                                Button("同意配對") {
                                    manager.invitePeer(peer)
                                }
                                .buttonStyle(BorderlessButtonStyle())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Color.accentColor.opacity(0.1))
                                .cornerRadius(6)
                            }
                        }
                    }
                }
            }
            .navigationTitle("設定")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("完成") { showSettings = false }
                }
            }
            .fileImporter(isPresented: $showFilePicker,
                          allowedContentTypes: [UTType("com.miachat.cryptlink") ?? .data],
                          allowsMultipleSelection: false) { handleFileImport($0) }
            .alert(isPresented: $showAlert) {
                Alert(title: Text("MiaChat"), message: Text(alertMsg), dismissButton: .default(Text("OK")))
            }
        }
        .navigationViewStyle(StackNavigationViewStyle())
    }

    // MARK: - Actions
    private func sendText() {
        guard !messageText.isEmpty else { return }
        let text = messageText
        messageText = ""
        _ = manager.sendText(text, displayName: displayName)
        let prefix = cryptlinkLoaded ? "🔒" : "📢"
        let msg = ChatMessage(text: "\(prefix) 我: \(text)", imageData: nil, isEncrypted: cryptlinkLoaded)
        manager.messages.append(msg)
        if manager.messages.count > MultipeerManager.maxMessages { manager.messages.removeFirst() }
    }

    private func deleteAllTraces() {
        manager.deleteAllTraces()
        cryptlinkLoaded = false
        manager.symmetricKey = nil
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            loadCryptlink(from: url)
        case .failure(let e):
            alertMsg = "選擇器錯誤：\(e.localizedDescription)"; showAlert = true
        }
    }

    private func loadCryptlink(from url: URL) {
        let isSecurityScoped = url.startAccessingSecurityScopedResource()
        defer { if isSecurityScoped { url.stopAccessingSecurityScopedResource() } }
        
        do {
            let data = try Data(contentsOf: url)
            guard data.count == 64 else {
                alertMsg = "格式錯誤：需 64 bytes，實為 \(data.count) bytes。"
                showAlert = true; return
            }
            manager.symmetricKey = MiaChatCrypto.deriveKey(
                entropy: Data(data[0..<32]), salt: Data(data[32..<64]))
            manager.resetSeq()
            cryptlinkLoaded = true
            alertMsg = "金鑰載入成功，AES-256-GCM 已啟用。"
            showAlert = true
        } catch {
            alertMsg = "讀取失敗：\(error.localizedDescription)"; showAlert = true
        }
    }
}

// MARK: - UIImagePickerController bridge (iOS 14 compatible)
struct ImagePickerView: UIViewControllerRepresentable {
    @Binding var imageData: Data?
    @Environment(\.presentationMode) private var presentationMode

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .photoLibrary
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: UIImagePickerController, context: Context) {}

    class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let parent: ImagePickerView
        init(_ parent: ImagePickerView) { self.parent = parent }

        func imagePickerController(_ picker: UIImagePickerController,
                                   didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
            if let image = info[.originalImage] as? UIImage {
                parent.imageData = image.jpegData(compressionQuality: 0.6)
            }
            parent.presentationMode.wrappedValue.dismiss()
        }

        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) {
            parent.presentationMode.wrappedValue.dismiss()
        }
    }
}

// MARK: - .cryptlink Generator Component
struct GeneratorView: View {
    let onGenerate: (Data) -> Void

    enum Mode: String, CaseIterable, Identifiable {
        case random = "自動生成"
        case passphrase = "自定義生成"
        var id: String { self.rawValue }
    }

    @State private var mode: Mode = .random
    @State private var passphrase: String = ""
    @State private var saltString: String = ""   // Added custom salt/seed
    @State private var showShareSheet = false
    @State private var generatedData: Data? = nil
    @State private var status: String = ""

    private let maxIterations: UInt32 = 500000

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Mode Picker
            Picker("模式", selection: $mode) {
                ForEach(Mode.allCases) { m in
                    Text(m.rawValue).tag(m)
                }
            }
            .pickerStyle(SegmentedPickerStyle())

            if mode == .passphrase {
                // Passphrase input
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Image(systemName: "key.fill").foregroundColor(.secondary)
                        TextField("主要密語 (Passphrase)", text: $passphrase)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                    }
                    HStack {
                        Image(systemName: "leaf.fill").foregroundColor(.secondary)
                        TextField("自訂鹽值/種子 (Salt/Seed)", text: $saltString)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                    }
                }
                Text("安全等級：最高 (500,000 迭代)")
                    .font(.caption2).foregroundColor(.secondary)
            } else {
                Text("模式：CSPRNG 物理級隨機數 (最高安全性)")
                    .font(.caption).foregroundColor(.secondary)
            }

            // Description info
            Text(mode == .random
                 ? "系統會生成一對 64-byte 隨機數。雙方需共享此檔案才可同步連線。"
                 : "雙方只需輸入**相同密語**與**相同鹽值**，即可算出相同金鑰完成配對。")
                .font(.caption2).foregroundColor(.blue)

            // Unified Generate & Export button
            Button(action: { generate(export: true) }) {
                Label("生成並匯出", systemImage: "square.and.arrow.up")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(Color.accentColor.opacity(0.1))
                    .cornerRadius(8)
            }

            // Status
            if !status.isEmpty {
                Text(status).font(.caption).foregroundColor(.blue)
            }
        }
        .padding(.vertical, 4)
        .sheet(isPresented: $showShareSheet) {
            if let data = generatedData {
                ShareSheet(items: [exportURL(data: data)])
            }
        }
    }

    private func generate(export: Bool) {
        showShareSheet = false
        status = "處理中..."
        
        DispatchQueue.global(qos: .userInitiated).async {
            let keyData = derive()
            DispatchQueue.main.async {
                generatedData = keyData
                onGenerate(keyData)
                if export {
                    status = "✅ 已生成並匯出"
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
                        showShareSheet = true
                    }
                } else {
                    status = "✅ 已生成並自動載入至 App"
                }
            }
        }
    }

    private func derive() -> Data {
        if mode == .random {
            var buf = [UInt8](repeating: 0, count: 64)
            _ = SecRandomCopyBytes(kSecRandomDefault, 64, &buf)
            return Data(buf)
        } else {
            let pw = passphrase.isEmpty ? Data("default-pw".utf8) : Data(passphrase.utf8)
            let salt = saltString.isEmpty ? Data("default-salt".utf8) : Data(saltString.utf8)
            
            // Derive 32 bytes for entropy and 32 bytes for salt (HKDF-like separation)
            let entropyData = pbkdf2(password: pw, salt: salt + Data("-entropy".utf8), rounds: maxIterations)
            let saltData    = pbkdf2(password: pw, salt: salt + Data("-salt".utf8),    rounds: maxIterations)
            return entropyData + saltData
        }
    }

    private func pbkdf2(password: Data, salt: Data, rounds: UInt32) -> Data {
        var result = [UInt8](repeating: 0, count: 32)
        result.withUnsafeMutableBufferPointer { resultPtr in
            guard let baseAddress = resultPtr.baseAddress else { return }
            mlock(baseAddress, 32)
            password.withUnsafeBytes { pwPtr in
                salt.withUnsafeBytes { saltPtr in
                    _ = CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.baseAddress, password.count,
                        saltPtr.baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        rounds,
                        baseAddress, 32)
                }
            }
        }
        let output = Data(result)
        // Zero-fill (Anti-forensics) and unlock memory
        result.withUnsafeMutableBufferPointer { resultPtr in
            guard let baseAddress = resultPtr.baseAddress else { return }
            memset_s(baseAddress, 32, 0, 32)
            munlock(baseAddress, 32)
        }
        return output
    }

    private func randomData() -> Data {
        var buf = [UInt8](repeating: 0, count: 64)
        buf.withUnsafeMutableBufferPointer { ptr in
            guard let baseAddress = ptr.baseAddress else { return }
            mlock(baseAddress, 64)
            _ = SecRandomCopyBytes(kSecRandomDefault, 64, baseAddress)
        }
        let output = Data(buf)
        // Zero-fill and unlock
        buf.withUnsafeMutableBufferPointer { ptr in
            guard let baseAddress = ptr.baseAddress else { return }
            memset_s(baseAddress, 64, 0, 64)
            munlock(baseAddress, 64)
        }
        return output
    }

    private func exportURL(data: Data) -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("secret.cryptlink")
        try? data.write(to: url)
        return url
    }
}

// MARK: - Identifiable Wrapper for Image
struct IdentifiableImage: Identifiable {
    let id = UUID()
    let image: UIImage
}

// MARK: - Image Saver Helper
class ImageSaver: NSObject {
    func writeToPhotoAlbum(image: UIImage) {
        UIImageWriteToSavedPhotosAlbum(image, self, #selector(saveCompleted), nil)
    }
    @objc func saveCompleted(_ image: UIImage, didFinishSavingWithError error: Error?, contextInfo: UnsafeRawPointer) {
        print("Save finished!")
    }
}

// MARK: - Image Detail View (Zoom & Save)
struct ImageDetailView: View {
    let image: UIImage
    @Environment(\.presentationMode) var presentationMode
    @State private var scale: CGFloat = 1.0
    @State private var lastScale: CGFloat = 1.0
    @State private var offset: CGSize = .zero
    @State private var lastOffset: CGSize = .zero

    var body: some View {
        ZStack {
            Color.black.edgesIgnoringSafeArea(.all)
            
            Image(uiImage: image)
                .resizable()
                .aspectRatio(contentMode: .fit)
                .scaleEffect(scale)
                .offset(offset)
                .gesture(
                    MagnificationGesture()
                        .onChanged { value in
                            let delta = value / lastScale
                            lastScale = value
                            scale *= delta
                        }
                        .onEnded { _ in lastScale = 1.0 }
                )
                .simultaneousGesture(
                    DragGesture()
                        .onChanged { value in
                            offset = CGSize(width: lastOffset.width + value.translation.width,
                                            height: lastOffset.height + value.translation.height)
                        }
                        .onEnded { _ in lastOffset = offset }
                )
                .onTapGesture(count: 2) {
                    withAnimation {
                        scale = scale > 1 ? 1 : 2
                        offset = .zero
                        lastOffset = .zero
                    }
                }

            VStack {
                HStack {
                    Button(action: { presentationMode.wrappedValue.dismiss() }) {
                        Image(systemName: "xmark.circle.fill")
                            .font(.title)
                            .foregroundColor(.white.opacity(0.8))
                    }
                    Spacer()
                    Button(action: saveImage) {
                        Label("儲存圖片", systemImage: "square.and.arrow.down")
                            .padding(8)
                            .background(Color.white.opacity(0.2))
                            .cornerRadius(8)
                            .foregroundColor(.white)
                    }
                }
                .padding()
                Spacer()
            }
        }
    }

    private func saveImage() {
        let saver = ImageSaver()
        saver.writeToPhotoAlbum(image: image)
    }
}

// MARK: - Share Sheet
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}

import Foundation
import MultipeerConnectivity
import SwiftUI
import CryptoKit

// MARK: - Crypto helpers

struct MiaChatCrypto {
    static func deriveKey(entropy: Data, salt: Data) -> SymmetricKey {
        let ikm = SymmetricKey(data: entropy)
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt,
                                      info: Data("MiaChat-AES256GCM-v1".utf8), outputByteCount: 32)
    }

    static func encrypt(plaintext: Data, key: SymmetricKey, seq: UInt32) throws -> Data {
        var nonce = Data(count: 12)
        var seqBig = seq.bigEndian
        withUnsafeBytes(of: &seqBig) { nonce.replaceSubrange(0..<4, with: $0) }
        var tail = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, 8, &tail)
        nonce.replaceSubrange(4..., with: tail)
        let aesNonce = try AES.GCM.Nonce(data: nonce)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: aesNonce)
        var pkt = Data()
        withUnsafeBytes(of: seq.bigEndian) { pkt.append(contentsOf: $0) }
        pkt.append(nonce); pkt.append(sealed.ciphertext); pkt.append(sealed.tag)
        return pkt
    }

    static func decrypt(packet: Data, key: SymmetricKey, minSeq: UInt32) throws -> (Data, UInt32) {
        guard packet.count >= 32 else { throw MCError.tooShort }
        let seq = packet[0..<4].withUnsafeBytes { $0.load(as: UInt32.self).byteSwapped }
        guard seq >= minSeq else { throw MCError.replay }
        let nonce = try AES.GCM.Nonce(data: packet[4..<16])
        let ciphertextAndTag = packet[16...]
        guard ciphertextAndTag.count >= 16 else { throw MCError.tooShort }
        let box = try AES.GCM.SealedBox(nonce: nonce,
                                         ciphertext: ciphertextAndTag.dropLast(16),
                                         tag: ciphertextAndTag.suffix(16))
        return (try AES.GCM.open(box, using: key), seq)
    }
}

enum MCError: Error { case tooShort, replay }

// Packet magic bytes
private let ENC_MAGIC:   UInt8 = 0xAE
private let PLAIN_MAGIC: UInt8 = 0x50

// MARK: - Message model

struct ChatMessage: Identifiable {
    let id = UUID()
    let text: String          // display string
    let imageData: Data?      // non-nil when it's an image
    let isEncrypted: Bool
}

// MARK: - MultipeerManager

class MultipeerManager: NSObject, ObservableObject,
    MCNearbyServiceAdvertiserDelegate, MCNearbyServiceBrowserDelegate, MCSessionDelegate {

    static let maxMessages = 10

    @Published var connectedPeers: [MCPeerID] = []
    @Published var availablePeers: [MCPeerID] = [] // Peers found but not connected
    @Published var messages: [ChatMessage] = []

    private var peerDiscoveryInfo: [MCPeerID: [String: String]] = [:]

    var symmetricKey: SymmetricKey? = nil {
        didSet {
            // Root key changed -> Reset both chains and restart discovery
            if let key = symmetricKey {
                sendChainKey = key
                recvChainKey = key
            } else {
                sendChainKey = nil
                recvChainKey = nil
            }
            resetSeq()
            stop()
            start()
        }
    }
    
    // Symmetric Ratchet State: Forward Secrecy
    private var sendChainKey: SymmetricKey? = nil
    private var recvChainKey: SymmetricKey? = nil
    private var sendSeq: UInt32 = 0
    private var recvSeq: UInt32 = 0

    private let myPeer = MCPeerID(displayName: UUID().uuidString) // anonymous peer ID
    private var session: MCSession!
    private var advertiser: MCNearbyServiceAdvertiser!
    private var browser:    MCNearbyServiceBrowser!

    /// Derives a short hex token from the symmetric key so only peers with the same key can discover each other.
    private var discoveryToken: String {
        guard let key = symmetricKey else { return "NOKEY" }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: key,
            salt: Data("MiaChat-Discovery-v1".utf8),
            info: Data(),
            outputByteCount: 8
        )
        return derived.withUnsafeBytes { Data($0).map { String(format: "%02x", $0) }.joined() }
    }

    override init() {
        super.init()
        session = MCSession(peer: myPeer, securityIdentity: nil, encryptionPreference: .required)
        session.delegate = self
    }

    /// Public discovery service type
    private let serviceType = "miachat-stealth"

    func start() {
        let token = discoveryToken
        advertiser = MCNearbyServiceAdvertiser(peer: myPeer,
                                               discoveryInfo: ["t": token],
                                               serviceType: "miachat-stealth")
        advertiser.delegate = self
        advertiser.startAdvertisingPeer()

        browser = MCNearbyServiceBrowser(peer: myPeer, serviceType: "miachat-stealth")
        browser.delegate = self
        browser.startBrowsingForPeers()
    }

    func stop() {
        advertiser?.stopAdvertisingPeer()
        browser?.stopBrowsingForPeers()
        session.disconnect()
        DispatchQueue.main.async { 
            self.connectedPeers = [] 
            self.availablePeers = []
            self.peerDiscoveryInfo = [:]
        }
    }
    
    func invitePeer(_ peerID: MCPeerID) {
        self.browser.invitePeer(peerID, to: session, withContext: nil, timeout: 30)
    }
    
    func resetSeq() { 
        sendSeq = 0; recvSeq = 0 
        if let root = symmetricKey {
            sendChainKey = root
            recvChainKey = root
        }
    }

    /// Delete all traces: messages + keys + ratchet state
    func deleteAllTraces() {
        DispatchQueue.main.async { self.messages.removeAll() }
        symmetricKey = nil   // triggers didSet -> resets chains & discovery
    }

    // MARK: - Symmetric Ratchet Logic
    
    /// Derives the next Message Key and updates the Send Chain Key
    private func ratchetSend() -> SymmetricKey? {
        guard let chain = sendChainKey else { return nil }
        // Message key for current message
        let msgKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: chain, salt: Data(), info: Data("msg-key".utf8), outputByteCount: 32)
        // Advance chain for next message
        let nextChain = HKDF<SHA256>.deriveKey(inputKeyMaterial: chain, salt: Data(), info: Data("chain-step".utf8), outputByteCount: 32)
        sendChainKey = nextChain
        return msgKey
    }
    
    /// Derives the next Message Key and updates the Receive Chain Key
    private func ratchetRecv() -> SymmetricKey? {
        guard let chain = recvChainKey else { return nil }
        // Message key for current message
        let msgKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: chain, salt: Data(), info: Data("msg-key".utf8), outputByteCount: 32)
        // Advance chain for next message
        let nextChain = HKDF<SHA256>.deriveKey(inputKeyMaterial: chain, salt: Data(), info: Data("chain-step".utf8), outputByteCount: 32)
        recvChainKey = nextChain
        return msgKey
    }

    // MARK: Send Logic
    func sendText(_ text: String, displayName: String) -> Bool {
        sendPayload(type: "text", body: Data(text.utf8), displayName: displayName)
    }

    func sendImage(_ imageData: Data, displayName: String) -> Bool {
        sendPayload(type: "image", body: imageData, displayName: displayName)
    }

    private func sendPayload(type: String, body: Data, displayName: String) -> Bool {
        guard !session.connectedPeers.isEmpty else { return false }
        do {
            let wrapper: [String: String] = [
                "t": type,
                "n": displayName,
                "d": body.base64EncodedString()
            ]
            let json = try JSONSerialization.data(withJSONObject: wrapper)
            let packet: Data
            
            // Apply Ratchet: use ephemeral key
            if let msgKey = ratchetSend() {
                var enc = try MiaChatCrypto.encrypt(plaintext: json, key: msgKey, seq: sendSeq)
                sendSeq += 1
                enc.insert(ENC_MAGIC, at: enc.startIndex)
                packet = enc
            } else {
                var plain = json
                plain.insert(PLAIN_MAGIC, at: plain.startIndex)
                packet = plain
            }
            try session.send(packet, toPeers: session.connectedPeers, with: .reliable)
            return true
        } catch { print("Send error: \(error)"); return false }
    }

    private func appendMessage(_ msg: ChatMessage) {
        DispatchQueue.main.async {
            self.messages.append(msg)
            if self.messages.count > MultipeerManager.maxMessages {
                self.messages.removeFirst()
            }
        }
    }

    // MARK: - Delegates
    func advertiser(_ advertiser: MCNearbyServiceAdvertiser, didReceiveInvitationFromPeer peerID: MCPeerID, withContext context: Data?, invitationHandler: @escaping (Bool, MCSession?) -> Void) {
        invitationHandler(true, session)
    }

    func browser(_ browser: MCNearbyServiceBrowser, foundPeer peerID: MCPeerID, withDiscoveryInfo info: [String: String]?) {
        let peerToken = info?["t"]
        
        DispatchQueue.main.async {
            self.peerDiscoveryInfo[peerID] = info
            // Auto-invite if tokens match (existing cryptlink pair)
            if let token = peerToken, token == self.discoveryToken {
                self.browser.invitePeer(peerID, to: self.session, withContext: nil, timeout: 30)
            } else if !self.connectedPeers.contains(peerID) {
                // Otherwise add to available list for manual pairing
                if !self.availablePeers.contains(peerID) {
                    self.availablePeers.append(peerID)
                }
            }
        }
    }
    
    func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {
        DispatchQueue.main.async {
            self.availablePeers.removeAll { $0 == peerID }
            self.peerDiscoveryInfo.removeValue(forKey: peerID)
        }
    }

    func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        DispatchQueue.main.async {
            self.connectedPeers = session.connectedPeers
            if state == .connected {
                self.availablePeers.removeAll { $0 == peerID }
                self.appendMessage(ChatMessage(text: "📡 頻道訊號穩定", imageData: nil, isEncrypted: self.symmetricKey != nil))
            } else if state == .notConnected {
                // If we lose connection, but the browser still sees them, it might be added back to available
                // In practice, foundPeer will trigger again if browser is running
            }
        }
    }

    func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        guard !data.isEmpty else { return }
        let magic = data[0]
        let body  = data.dropFirst()
        let isEnc = magic == ENC_MAGIC

        let jsonData: Data?
        if isEnc {
            // Apply Ratchet: use next available ephemeral key
            guard let msgKey = ratchetRecv() else {
                return // Silent fail: No key loaded
            }
            guard let (plain, seq) = try? MiaChatCrypto.decrypt(packet: Data(body), key: msgKey, minSeq: recvSeq) else {
                // Silent fail: Decryption/Ratchet sync failed
                return
            }
            recvSeq = seq + 1
            jsonData = plain
        } else {
            jsonData = Data(body)
        }

        guard let jd = jsonData,
              let dict = try? JSONSerialization.jsonObject(with: jd) as? [String: String],
              let type = dict["t"],
              let d64 = dict["d"],
              let rawBody = Data(base64Encoded: d64) else { return }
        
        let name = dict["n"] ?? "Unknown"

        let prefix = isEnc ? "🔒" : "📢"
        if type == "text", let text = String(data: rawBody, encoding: .utf8) {
            appendMessage(ChatMessage(text: "\(prefix) \(name): \(text)", imageData: nil, isEncrypted: isEnc))
        } else if type == "image" {
            appendMessage(ChatMessage(text: "\(prefix) \(name) 傳送了一張圖片", imageData: rawBody, isEncrypted: isEnc))
        }
    }

    func session(_ session: MCSession, didReceive stream: InputStream, withName streamName: String, fromPeer peerID: MCPeerID) {}
    func session(_ session: MCSession, didStartReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, with progress: Progress) {}
    func session(_ session: MCSession, didFinishReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, at localURL: URL?, withError error: Error?) {}
}

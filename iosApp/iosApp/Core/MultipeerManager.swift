import Foundation
import MultipeerConnectivity
import SwiftUI
import CryptoKit
import Shared

enum MCError: Error { case tooShort, replay, noKey }

// Packet magic bytes
private let ENC_MAGIC:      UInt8 = 0xAE
private let PLAIN_MAGIC:    UInt8 = 0x50
private let PAIR_REQ_MAGIC: UInt8 = 0x71
private let PAIR_ACK_MAGIC: UInt8 = 0x72
private let DH_HS_MAGIC:    UInt8 = 0x73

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
    @Published var foundPeers: [MCPeerID] = []
    @Published var messages: [ChatMessage] = []

    // Pairing interaction state
    @Published var pairingCandidate: MCPeerID? = nil
    private var pendingRemotePubKey: Data? = nil
    private var pendingInvitationHandler: ((Bool, MCSession?) -> Void)? = nil

    // KMP True Double Ratchet Engine
    private var ratchetState: DoubleRatchetState? = nil
    private let cryptoProvider = SwiftCryptoDelegate()

    // Root PSK (Seed) used for pairing and discovery
    var symmetricKey: SymmetricKey? = nil {
        didSet {
            self.resetRatchet()
            self.restartDiscovery()
        }
    }

    private func restartDiscovery() {
        advertiser?.stopAdvertisingPeer()
        browser?.stopBrowsingForPeers()
        start()
    }

    private let myPeer = MCPeerID(displayName: UUID().uuidString)
    private var session: MCSession!
    private var advertiser: MCNearbyServiceAdvertiser?
    private var browser:    MCNearbyServiceBrowser?
    private var isStarted = false
    private var currentDiscoveryToken: String? = nil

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

    func start() {
        let token = discoveryToken
        
        // Don't clear peers list during routine restart to avoid flickering
        stop(clearPeers: currentDiscoveryToken != token) 
        
        isStarted = true
        currentDiscoveryToken = token
        
        let adv = MCNearbyServiceAdvertiser(peer: myPeer,
                                               discoveryInfo: ["t": token],
                                               serviceType: "miachat-stealth")
        adv.delegate = self
        adv.startAdvertisingPeer()
        self.advertiser = adv
        
        let br = MCNearbyServiceBrowser(peer: myPeer, serviceType: "miachat-stealth")
        br.delegate = self
        br.startBrowsingForPeers()
        self.browser = br
    }

    func stop(clearPeers: Bool = true) {
        isStarted = false
        advertiser?.stopAdvertisingPeer()
        browser?.stopBrowsingForPeers()
        advertiser = nil
        browser = nil
        session.disconnect()
        if clearPeers {
            DispatchQueue.main.async { 
                if !self.connectedPeers.isEmpty { self.connectedPeers = [] }
                if !self.foundPeers.isEmpty { self.foundPeers = [] }
            }
        }
    }
    
    // Resets the Double Ratchet state based on current root key
    func resetRatchet() { 
        ratchetState?.destroy()
        if let root = symmetricKey {
            let state = DoubleRatchetState(cryptoProvider: cryptoProvider)
            var ikmData = Data()
            root.withUnsafeBytes { ikmData.append(contentsOf: $0) }
            state.initialize(sharedSecret: ikmData.toKotlinByteArray(), defaultSalt: Data().toKotlinByteArray())
            ratchetState = state
        } else {
            ratchetState = nil
        }
    }

    // Call resetSeq for ContentView backwards compatibility
    func resetSeq() {
        self.resetRatchet()
    }

    /// Delete all traces: messages + keys + ratchet state
    func deleteAllTraces() {
        DispatchQueue.main.async {
            self.messages.removeAll()
            self.symmetricKey = nil   // triggers didSet -> resets chains & discovery
        }
    }

    func invitePeer(_ peerID: MCPeerID) {
        self.browser?.invitePeer(peerID, to: self.session, withContext: nil, timeout: 30)
    }
    
    // MARK: - Interactive Pairing Handshake
    
    func sendPairingRequest(to peerID: MCPeerID) {
        // 1. Generate a temporary ECDH key pair for this pairing session
        let myPair = cryptoProvider.generateX25519KeyPair()
        let myPub = myPair.publicKey.toData()
        
        // 2. Store our private key
        UserDefaults.standard.set(myPair.privateKey.toData(), forKey: "temp_pairing_priv_\(peerID.displayName)")
        
        // 3. Invite with Public Key in context
        self.browser?.invitePeer(peerID, to: self.session, withContext: myPub, timeout: 30)
    }
    
    func acceptPairingRequest() {
        guard let peer = pairingCandidate, let remotePub = pendingRemotePubKey, let handler = pendingInvitationHandler else { return }
        
        // 1. Generate our own ECDH key pair
        let myPair = cryptoProvider.generateX25519KeyPair()
        
        // 2. Calculate Shared Secret
        let sharedSecret = cryptoProvider.performECDH(privateKey: myPair.privateKey, publicKey: remotePub.toKotlinByteArray())
        
        // 3. Derive 32-byte Root Key
        let ikm = sharedSecret.toData()
        let salt = Data("MiaChat-Pairing-v1".utf8).toKotlinByteArray()
        let finalSecret = cryptoProvider.hkdf(salt: salt, ikm: ikm.toKotlinByteArray(), info: Data("pairing-root".utf8).toKotlinByteArray(), outputLength: 32).toData()
        
        // 4. Update state
        self.symmetricKey = SymmetricKey(data: finalSecret)
        
        // 5. Store our public key to send AFTER connection is established
        UserDefaults.standard.set(myPair.publicKey.toData(), forKey: "temp_pairing_ack_pub_\(peer.displayName)")
        
        // 6. Accept Session
        handler(true, session)
        
        // 7. Cleanup
        pairingCandidate = nil
        pendingRemotePubKey = nil
        pendingInvitationHandler = nil
    }
    
    func rejectPairingRequest() {
        DispatchQueue.main.async {
            self.pendingInvitationHandler?(false, nil)
            self.pairingCandidate = nil
            self.pendingRemotePubKey = nil
            self.pendingInvitationHandler = nil
        }
    }

    // MARK: Send Logic
    func sendText(_ text: String, displayName: String) -> Bool {
        sendPayload(type: "text", body: Data(text.utf8), displayName: displayName)
    }

    func sendImage(_ imageData: Data, displayName: String) -> Bool {
        sendPayload(type: "image", body: imageData, displayName: displayName)
    }

    private func sendPayload(type: String, body: Data, displayName: String) -> Bool {
        guard !self.session.connectedPeers.isEmpty else { return false }
        let wrapper: [String: String] = [
            "t": type,
            "n": displayName,
            "d": body.base64EncodedString()
        ]
        guard let json = try? JSONSerialization.data(withJSONObject: wrapper) else { return false }
        let packet: Data
        
        if let rs = self.ratchetState {
            // Apply True Double Ratchet
            let result = rs.ratchetEncrypt(plaintext: json.toKotlinByteArray())
            let ciphertext = result.first!.toData()
            let header = result.second!
            let pubKey = header.dhPublicKey.toData()
            let seqN: UInt32 = UInt32(header.n)
            let seqPn: UInt32 = UInt32(header.pn)
            
            // Pack: MAGIC(1) + PUBKEY(32) + N(4) + PN(4) + CIPHERTEXT(Var)
            var enc = Data()
            enc.append(ENC_MAGIC)
            enc.append(pubKey)
            withUnsafeBytes(of: seqN.bigEndian) { enc.append(contentsOf: $0) }
            withUnsafeBytes(of: seqPn.bigEndian) { enc.append(contentsOf: $0) }
            enc.append(ciphertext)
            packet = enc
        } else {
            var plain = json
            plain.insert(PLAIN_MAGIC, at: plain.startIndex)
            packet = plain
        }
        
        // use try? since session.send throws but catch was reported unreachable
        return (try? self.session.send(packet, toPeers: self.session.connectedPeers, with: .reliable)) != nil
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
        if let pubKey = context, pubKey.count == 32 {
            // Manual pairing flow
            DispatchQueue.main.async {
                self.pairingCandidate = peerID
                self.pendingRemotePubKey = pubKey
                self.pendingInvitationHandler = invitationHandler
            }
        } else {
            // Automatic flow (likely already has PSK)
            invitationHandler(true, session)
        }
    }

    func browser(_ browser: MCNearbyServiceBrowser, foundPeer peerID: MCPeerID, withDiscoveryInfo info: [String: String]?) {
        guard let peerToken = info?["t"], peerToken == discoveryToken else { return }
        
        DispatchQueue.main.async {
            if !self.foundPeers.contains(peerID) && !self.connectedPeers.contains(peerID) {
                self.foundPeers.append(peerID)
            }
        }
        
        // Auto-invite ONLY if a key is loaded (Private Channel). 
        // Public channel REQUIRES manual invitation to avoid monitoring.
        if symmetricKey != nil {
            self.browser?.invitePeer(peerID, to: self.session, withContext: nil, timeout: 30)
        }
    }
    func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {
        DispatchQueue.main.async {
            if self.foundPeers.contains(peerID) {
                self.foundPeers.removeAll(where: { $0 == peerID })
            }
        }
    }

    func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        DispatchQueue.main.async {
            let newConnected = session.connectedPeers
            if self.connectedPeers != newConnected {
                self.connectedPeers = newConnected
            }
            
            if state == .connected {
                if self.foundPeers.contains(peerID) {
                    self.foundPeers.removeAll(where: { $0 == peerID })
                }
                self.appendMessage(ChatMessage(text: "🔗 \(self.symmetricKey != nil ? "加密" : "公開")連線成功", imageData: nil, isEncrypted: self.symmetricKey != nil))
                
                // If we have a symmetric key (Private OR just Paired), send DH Handshake
                if let rs = self.ratchetState {
                    var pkt = Data([DH_HS_MAGIC])
                    pkt.append(rs.getPublicKey().toData())
                    try? self.session.send(pkt, toPeers: [peerID], with: .reliable)
                }

                // If we have a pending PAIR_ACK to send, do it now
                if let ackPub = UserDefaults.standard.data(forKey: "temp_pairing_ack_pub_\(peerID.displayName)") {
                    var pkt = Data([PAIR_ACK_MAGIC])
                    pkt.append(ackPub)
                    try? self.session.send(pkt, toPeers: [peerID], with: .reliable)
                    UserDefaults.standard.removeObject(forKey: "temp_pairing_ack_pub_\(peerID.displayName)")
                }
            }
        }
    }

    func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        guard !data.isEmpty else { return }
        let magic = data[0]
        let isEnc = magic == ENC_MAGIC

        if magic == PAIR_REQ_MAGIC {
            // Received pairing request context (handled in didReceiveInvitation)
            return
        }
        
        if magic == DH_HS_MAGIC {
            // DH Handshake: Received remote's initial public key
            let remotePub = data.dropFirst()
            guard let rs = self.ratchetState else { return }
            
            // Deterministic roles for DH Step
            let isInitiator = self.myPeer.displayName < peerID.displayName
            rs.handshake(remotePublicKey: remotePub.toKotlinByteArray(), isInitiator: isInitiator)
            
            self.appendMessage(ChatMessage(text: "⚡️ 已建立雙棘輪信道", imageData: nil, isEncrypted: true))
            return
        }
        
        if magic == PAIR_ACK_MAGIC {
            // Received pairing response
            let remotePub = data.dropFirst()
            if let myPrivData = UserDefaults.standard.data(forKey: "temp_pairing_priv_\(peerID.displayName)") {
                let sharedSecret = self.cryptoProvider.performECDH(privateKey: myPrivData.toKotlinByteArray(), publicKey: remotePub.toKotlinByteArray())
                let salt = Data("MiaChat-Pairing-v1".utf8).toKotlinByteArray()
                let finalSecret = self.cryptoProvider.hkdf(salt: salt, ikm: sharedSecret, info: Data("pairing-root".utf8).toKotlinByteArray(), outputLength: 32).toData()
                
                DispatchQueue.main.async {
                    self.symmetricKey = SymmetricKey(data: finalSecret)
                    UserDefaults.standard.removeObject(forKey: "temp_pairing_priv_\(peerID.displayName)")
                }
            }
            return
        }

        let jsonData: Data?
        if isEnc {
            guard let rs = self.ratchetState else { return }
            // Unpack: MAGIC(1) + PUBKEY(32) + N(4) + PN(4) + CIPHERTEXT(Var)
            guard data.count > 1 + 32 + 4 + 4 + 16 else { return } // header + tag min
            
            let pubKey = data.subdata(in: 1..<33)
            let seqN = data.subdata(in: 33..<37).withUnsafeBytes { $0.load(as: UInt32.self).byteSwapped }
            let seqPn = data.subdata(in: 37..<41).withUnsafeBytes { $0.load(as: UInt32.self).byteSwapped }
            let ciphertext = data.subdata(in: 41..<data.count)
            
            let header = MessageHeader(dhPublicKey: pubKey.toKotlinByteArray(), n: Int64(seqN), pn: Int64(seqPn))
            
            do {
                let plain = rs.ratchetDecrypt(header: header, ciphertext: ciphertext.toKotlinByteArray())
                // Verify decryption actually produced data
                let plainData = plain.toData()
                if plainData.isEmpty { return } 
                jsonData = plainData
            } catch {
                return
            }
        } else {
            jsonData = data.dropFirst()
        }

        guard let jd = jsonData,
              let dict = try? JSONSerialization.jsonObject(with: jd) as? [String: String],
              let type = dict["t"], let name = dict["n"], let d64 = dict["d"],
              let rawBody = Data(base64Encoded: d64) else { return }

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


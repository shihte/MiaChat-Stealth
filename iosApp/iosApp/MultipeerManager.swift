import CryptoKit
import Foundation
import MultipeerConnectivity
import Shared
import SwiftUI

// MARK: - Crypto helpers

struct MiaChatCrypto {
    static func deriveKey(entropy: Data, salt: Data) -> SymmetricKey {
        let ikm = SymmetricKey(data: entropy)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm, salt: salt,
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
        pkt.append(nonce)
        pkt.append(sealed.ciphertext)
        pkt.append(sealed.tag)
        return pkt
    }

    static func decrypt(packet: Data, key: SymmetricKey, minSeq: UInt32) throws -> (Data, UInt32) {
        guard packet.count >= 32 else { throw MCError.tooShort }
        let seq = packet[0..<4].withUnsafeBytes { $0.load(as: UInt32.self).byteSwapped }
        guard seq >= minSeq else { throw MCError.replay }
        let nonce = try AES.GCM.Nonce(data: packet[4..<16])
        let ciphertextAndTag = packet[16...]
        guard ciphertextAndTag.count >= 16 else { throw MCError.tooShort }
        let box = try AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: ciphertextAndTag.dropLast(16),
            tag: ciphertextAndTag.suffix(16))
        return (try AES.GCM.open(box, using: key), seq)
    }
}

enum MCError: Error { case tooShort, replay }

// MARK: - Message model

struct ChatMessage: Identifiable {
    let id = UUID()
    let text: String  // display string
    let imageData: Data?  // non-nil when it's an image
    let isEncrypted: Bool
}

// MultipeerManager class start...

struct IdentifiablePeer: Identifiable {
    let id: String
    let peer: MCPeerID
    init(peer: MCPeerID) {
        self.peer = peer
        self.id = peer.displayName
    }
}

// MARK: - MultipeerManager

class MultipeerManager: NSObject, ObservableObject,
    MCNearbyServiceAdvertiserDelegate, MCNearbyServiceBrowserDelegate, MCSessionDelegate
{
    private let ENC_MAGIC: UInt8 = 0xAE
    private let PLAIN_MAGIC: UInt8 = 0x50

    static let maxMessages = 10

    struct IdentifiablePeer: Identifiable {
        let id: String
        let peer: MCPeerID
        init(peer: MCPeerID) {
            self.peer = peer
            self.id = peer.displayName
        }
    }

    @Published var connectedPeers: [MCPeerID] = []
    @Published var messages: [ChatMessage] = []

    private var peerDiscoveryInfo: [MCPeerID: [String: String]] = [:]

    var symmetricKey: SymmetricKey? = nil {
        didSet {
            // Root key changed -> Reset both chains and restart discovery
            resetSeq()
            stop()
            start()
        }
    }

    private var ratchet: DoubleRatchetState?
    private let cryptoDelegate = SwiftCryptoDelegate()

    private let myPeer = MCPeerID(displayName: UUID().uuidString)  // anonymous peer ID
    private var session: MCSession!
    private var advertiser: MCNearbyServiceAdvertiser!
    private var browser: MCNearbyServiceBrowser!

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
        ratchet = DoubleRatchetState(cryptoProvider: cryptoDelegate)
    }

    /// Public discovery service type
    private let serviceType = "miachat-stealth"

    func start() {
        let token = discoveryToken
        advertiser = MCNearbyServiceAdvertiser(
            peer: myPeer,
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
            self.peerDiscoveryInfo = [:]
        }
    }

    func resetSeq() {
        // Ratchet state is now managed by DoubleRatchetState
    }

    /// Delete all traces: messages + keys + ratchet state
    func deleteAllTraces() {
        DispatchQueue.main.async { self.messages.removeAll() }
        symmetricKey = nil  // triggers didSet -> resets chains & discovery
        ratchet?.destroy()
    }

    private func resetRatchet(with peer: MCPeerID) {
        if let key = symmetricKey {
            let salt = Data("MiaChat-Ratchet-Salt-v1".utf8).toKotlinByteArray()
            // Deterministic initiator: the one with the "smaller" displayName string
            let isInitiator = myPeer.displayName < peer.displayName

            ratchet = DoubleRatchetState(cryptoProvider: cryptoDelegate)
            ratchet?.initialize(
                sharedSecret: key.withUnsafeBytes { Data($0).toKotlinByteArray() },
                defaultSalt: salt,
                isInitiator: isInitiator)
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
        guard !session.connectedPeers.isEmpty else { return false }
        do {
            let jsonDict: [String: String] = [
                "t": type,
                "n": displayName,
                "d": body.base64EncodedString(),
            ]
            let json = try JSONSerialization.data(withJSONObject: jsonDict)
            let packet: Data

            if let ratchet = ratchet, symmetricKey != nil {
                let result = ratchet.ratchetEncrypt(plaintext: json.toKotlinByteArray())
                let ciphertext = result.first!.toData()
                let seq = result.second!.int64Value
                let dhKey = result.third?.toData()

                var wrapper: [String: Any] = [
                    "c": ciphertext.base64EncodedString(),
                    "s": seq,
                ]
                if let dh = dhKey {
                    wrapper["k"] = dh.base64EncodedString()
                }

                let wrappedJson = try JSONSerialization.data(withJSONObject: wrapper)
                var enc = wrappedJson
                enc.insert(ENC_MAGIC, at: enc.startIndex)
                packet = enc
            } else {
                var plain = json
                plain.insert(PLAIN_MAGIC, at: plain.startIndex)
                packet = plain
            }
            try session.send(packet, toPeers: session.connectedPeers, with: .reliable)
            return true
        } catch {
            return false
        }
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
    func advertiser(
        _ advertiser: MCNearbyServiceAdvertiser, didReceiveInvitationFromPeer peerID: MCPeerID,
        withContext context: Data?, invitationHandler: @escaping (Bool, MCSession?) -> Void
    ) {
        // Auto-accept all incoming invitations since we only discover/invite matching tokens
        invitationHandler(true, session)
    }

    func browser(
        _ browser: MCNearbyServiceBrowser, foundPeer peerID: MCPeerID,
        withDiscoveryInfo info: [String: String]?
    ) {
        let peerToken = info?["t"]

        DispatchQueue.main.async {
            self.peerDiscoveryInfo[peerID] = info
            // Auto-invite if tokens match (existing cryptlink or unencrypted channel)
            if let token = peerToken, token == self.discoveryToken {
                self.browser.invitePeer(
                    peerID, to: self.session, withContext: "auto".data(using: .utf8), timeout: 30)
            }
        }
    }

    func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {
        DispatchQueue.main.async {
            self.peerDiscoveryInfo.removeValue(forKey: peerID)
        }
    }

    func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        DispatchQueue.main.async {
            self.connectedPeers = session.connectedPeers
            if state == .connected {
                self.resetRatchet(with: peerID)  // Initialize ratchet once connection is established
                self.appendMessage(
                    ChatMessage(
                        text: "📡 頻道訊號穩定", imageData: nil, isEncrypted: self.symmetricKey != nil))
            }
        }
    }

    func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        guard !data.isEmpty else { return }
        let magic = data[0]
        let body = data.dropFirst()
        let isEnc = magic == ENC_MAGIC

        let jsonData: Data?
        if isEnc {
            guard let ratchet = ratchet, symmetricKey != nil else {
                return
            }

            do {
                guard let wrapper = try JSONSerialization.jsonObject(with: body) as? [String: Any],
                    let cStr = wrapper["c"] as? String,
                    let cData = Data(base64Encoded: cStr),
                    let seqNum = wrapper["s"] as? NSNumber
                else {
                    return
                }

                let seq = seqNum.int64Value

                let remoteDH = (wrapper["k"] as? String).flatMap {
                    Data(base64Encoded: $0)?.toKotlinByteArray()
                }

                let plain = ratchet.ratchetDecrypt(
                    ciphertext: cData.toKotlinByteArray(),
                    seq: seq,
                    remoteDHKey: remoteDH)

                if plain.size == 0 {
                    return
                }

                jsonData = plain.toData()
            } catch {
                return  // Silent fail
            }
        } else {
            jsonData = Data(body)
        }

        guard let jd = jsonData else {
            return
        }

        do {
            guard let dict = try JSONSerialization.jsonObject(with: jd) as? [String: String] else {
                return
            }
            guard let type = dict["t"] else {
                return
            }
            guard let d64 = dict["d"], let rawBody = Data(base64Encoded: d64) else {
                return
            }

            let name = dict["n"] ?? "Unknown"
            let prefix = isEnc ? "🔒" : "📢"

            if type == "text", let text = String(data: rawBody, encoding: .utf8) {
                appendMessage(
                    ChatMessage(
                        text: "\(prefix) \(name): \(text)", imageData: nil, isEncrypted: isEnc))
            } else if type == "image" {
                appendMessage(
                    ChatMessage(
                        text: "\(prefix) \(name) 傳送了一張圖片", imageData: rawBody, isEncrypted: isEnc))
            }
        } catch {
            // Silently ignore
        }
    }

    func session(
        _ session: MCSession, didReceive stream: InputStream, withName streamName: String,
        fromPeer peerID: MCPeerID
    ) {}
    func session(
        _ session: MCSession, didStartReceivingResourceWithName resourceName: String,
        fromPeer peerID: MCPeerID, with progress: Progress
    ) {}
    func session(
        _ session: MCSession, didFinishReceivingResourceWithName resourceName: String,
        fromPeer peerID: MCPeerID, at localURL: URL?, withError error: Error?
    ) {}
}

// MARK: - Crypto Bridge (Moved for Visibility)

extension Data {
    func toKotlinByteArray() -> KotlinByteArray {
        let array = KotlinByteArray(size: Int32(self.count))
        for (index, byte) in self.enumerated() {
            array.set(index: Int32(index), value: Int8(bitPattern: byte))
        }
        return array
    }
}

extension KotlinByteArray {
    func toData() -> Data {
        var data = Data(capacity: Int(self.size))
        for i in 0..<self.size {
            data.append(UInt8(bitPattern: self.get(index: Int32(i))))
        }
        return data
    }
}

class SwiftCryptoDelegate: NSObject, HardwareCryptoProvider {

    func hkdf(
        salt: KotlinByteArray, ikm: KotlinByteArray, info: KotlinByteArray, outputLength: Int32
    ) -> KotlinByteArray {
        let rootKey = SymmetricKey(data: ikm.toData())
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: rootKey,
            salt: salt.toData(),
            info: info.toData(),
            outputByteCount: Int(outputLength)
        )
        return derived.withUnsafeBytes { Data($0).toKotlinByteArray() }
    }

    func encryptAesGcm(
        key: KotlinByteArray, nonce: KotlinByteArray, plaintext: KotlinByteArray,
        aad: KotlinByteArray?
    ) -> KotlinByteArray {
        do {
            let symKey = SymmetricKey(data: key.toData())
            let aesNonce = try AES.GCM.Nonce(data: nonce.toData())
            let aadData = aad?.toData() ?? Data()
            let ptData = plaintext.toData()

            let sealed = try AES.GCM.seal(
                ptData, using: symKey, nonce: aesNonce, authenticating: aadData)

            var pkt = Data()
            pkt.append(sealed.ciphertext)
            pkt.append(sealed.tag)
            return pkt.toKotlinByteArray()
        } catch {
            return Data().toKotlinByteArray()
        }
    }

    func decryptAesGcm(
        key: KotlinByteArray, nonce: KotlinByteArray, ciphertext: KotlinByteArray,
        aad: KotlinByteArray?
    ) -> KotlinByteArray {
        do {
            let symKey = SymmetricKey(data: key.toData())
            let aesNonce = try AES.GCM.Nonce(data: nonce.toData())
            let cData = ciphertext.toData()
            let aadData = aad?.toData() ?? Data()

            let box = try AES.GCM.SealedBox(
                nonce: aesNonce,
                ciphertext: cData.dropLast(16),
                tag: cData.suffix(16)
            )
            let plaintext = try AES.GCM.open(
                box, using: symKey, authenticating: aadData)
            return plaintext.toKotlinByteArray()
        } catch {
            return Data().toKotlinByteArray()
        }
    }

    func secureWipe(data: KotlinByteArray) {
        let size = Int(data.size)
        for i in 0..<size {
            data.set(index: Int32(i), value: 0)
        }
    }

    func generateX25519KeyPair() -> KotlinPair<KotlinByteArray, KotlinByteArray> {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyData = privateKey.publicKey.rawRepresentation
        return KotlinPair(
            first: privateKey.rawRepresentation.toKotlinByteArray(),
            second: publicKeyData.toKotlinByteArray())
    }

    func performECDH(privateKey: KotlinByteArray, publicKey: KotlinByteArray) -> KotlinByteArray {
        do {
            let myPriv = try Curve25519.KeyAgreement.PrivateKey(
                rawRepresentation: privateKey.toData())
            let theirPub = try Curve25519.KeyAgreement.PublicKey(
                rawRepresentation: publicKey.toData())
            let sharedSecret = try myPriv.sharedSecretFromKeyAgreement(with: theirPub)

            var secretData = Data()
            sharedSecret.withUnsafeBytes { secretData.append(contentsOf: $0) }
            return secretData.toKotlinByteArray()
        } catch {
            return Data(count: 32).toKotlinByteArray()
        }
    }
}

import Foundation
import MultipeerConnectivity
import SwiftUI
import CryptoKit

// MARK: - Encryption logic lives here to avoid SwiftUI reactive binding complexity

struct MiaChatCrypto {
    static func deriveKey(entropy: Data, salt: Data) -> SymmetricKey {
        let inputKeyMaterial = SymmetricKey(data: entropy)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKeyMaterial,
            salt: salt,
            info: Data("MiaChat-AES256GCM-v1".utf8),
            outputByteCount: 32
        )
    }

    static func encrypt(plaintext: Data, key: SymmetricKey, seq: UInt32) throws -> Data {
        var nonce = Data(count: 12)
        var seqBig = seq.bigEndian
        withUnsafeBytes(of: &seqBig) { nonce.replaceSubrange(0..<4, with: $0) }
        var randomTail = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, 8, &randomTail)
        nonce.replaceSubrange(4..., with: randomTail)
        let aesNonce = try AES.GCM.Nonce(data: nonce)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: aesNonce)
        var packet = Data()
        withUnsafeBytes(of: seq.bigEndian) { packet.append(contentsOf: $0) }
        packet.append(nonce)
        packet.append(sealed.ciphertext)
        packet.append(sealed.tag)
        return packet
    }

    static func decrypt(packet: Data, key: SymmetricKey, expectedMinSeq: UInt32) throws -> (plaintext: Data, seq: UInt32) {
        guard packet.count >= 4 + 12 + 16 else { throw MiaChatError.packetTooShort }
        let seq = packet[0..<4].withUnsafeBytes { $0.load(as: UInt32.self).byteSwapped }
        guard seq >= expectedMinSeq else { throw MiaChatError.replayAttack(seq) }
        let nonce = try AES.GCM.Nonce(data: packet[4..<16])
        let ciphertextAndTag = packet[16...]
        guard ciphertextAndTag.count >= 16 else { throw MiaChatError.packetTooShort }
        let tag = ciphertextAndTag.suffix(16)
        let ciphertext = ciphertextAndTag.dropLast(16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        return (try AES.GCM.open(box, using: key), seq)
    }
}

enum MiaChatError: Error {
    case packetTooShort
    case replayAttack(UInt32)
}

// MARK: - MultipeerManager

class MultipeerManager: NSObject, ObservableObject, MCNearbyServiceAdvertiserDelegate, MCNearbyServiceBrowserDelegate, MCSessionDelegate {

    static let serviceType = "miachat-stealth"

    @Published var connectedPeers: [MCPeerID] = []
    @Published var incomingMessages: [String] = []

    // Encryption state - set by ContentView when key is loaded
    var symmetricKey: SymmetricKey? = nil
    private var sendSeq: UInt32 = 0
    private var recvSeq: UInt32 = 0

    private let peerId = MCPeerID(displayName: UIDevice.current.name)
    private var session: MCSession!
    private var advertiser: MCNearbyServiceAdvertiser!
    private var browser: MCNearbyServiceBrowser!

    override init() {
        super.init()
        session = MCSession(peer: peerId, securityIdentity: nil, encryptionPreference: .required)
        session.delegate = self
        let cryptLinkHash = ["hash": "256_BIT_DERIVED_STATIC_HASH_HERE"]
        advertiser = MCNearbyServiceAdvertiser(peer: peerId, discoveryInfo: cryptLinkHash, serviceType: MultipeerManager.serviceType)
        advertiser.delegate = self
        browser = MCNearbyServiceBrowser(peer: peerId, serviceType: MultipeerManager.serviceType)
        browser.delegate = self
    }

    func start() {
        advertiser.startAdvertisingPeer()
        browser.startBrowsingForPeers()
    }

    func stop() {
        advertiser.stopAdvertisingPeer()
        browser.stopBrowsingForPeers()
        session.disconnect()
    }

    /// Encrypts and sends a message. Returns false if no key or no peers.
    func sendEncrypted(text: String) -> Bool {
        guard let key = symmetricKey, !session.connectedPeers.isEmpty else { return false }
        guard let data = text.data(using: .utf8) else { return false }
        do {
            let packet = try MiaChatCrypto.encrypt(plaintext: data, key: key, seq: sendSeq)
            sendSeq += 1
            try session.send(packet, toPeers: session.connectedPeers, with: .reliable)
            return true
        } catch {
            print("Encrypt/Send error: \(error)")
            return false
        }
    }

    func resetSeq() {
        sendSeq = 0
        recvSeq = 0
    }

    func wipeMessages() {
        DispatchQueue.main.async { self.incomingMessages.removeAll() }
    }

    // MARK: - Advertiser
    func advertiser(_ advertiser: MCNearbyServiceAdvertiser, didReceiveInvitationFromPeer peerID: MCPeerID, withContext context: Data?, invitationHandler: @escaping (Bool, MCSession?) -> Void) {
        invitationHandler(true, self.session)
    }

    // MARK: - Browser
    func browser(_ browser: MCNearbyServiceBrowser, foundPeer peerID: MCPeerID, withDiscoveryInfo info: [String: String]?) {
        guard let info = info, info["hash"] == "256_BIT_DERIVED_STATIC_HASH_HERE" else { return }
        browser.invitePeer(peerID, to: session, withContext: nil, timeout: 30)
    }

    func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {}

    // MARK: - Session
    func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        DispatchQueue.main.async { self.connectedPeers = session.connectedPeers }
    }

    func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        // Decrypt directly here - no SwiftUI binding needed
        guard let key = symmetricKey else {
            print("Received data but no key loaded - ignoring")
            return
        }
        do {
            let (plaintext, seq) = try MiaChatCrypto.decrypt(packet: data, key: key, expectedMinSeq: recvSeq)
            recvSeq = seq + 1
            if let msg = String(data: plaintext, encoding: .utf8) {
                DispatchQueue.main.async {
                    self.incomingMessages.append("Peer: \(msg)")
                    if self.incomingMessages.count > 3 {
                        self.incomingMessages.removeFirst()
                    }
                }
            }
        } catch MiaChatError.replayAttack(let seq) {
            print("REPLAY ATTACK BLOCKED: seq=\(seq)")
        } catch {
            print("Decryption failed: \(error)")
        }
    }

    func session(_ session: MCSession, didReceive stream: InputStream, withName streamName: String, fromPeer peerID: MCPeerID) {}
    func session(_ session: MCSession, didStartReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, with progress: Progress) {}
    func session(_ session: MCSession, didFinishReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, at localURL: URL?, withError error: Error?) {}
}

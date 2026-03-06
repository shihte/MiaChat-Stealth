import Foundation
import CryptoKit
import Shared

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
    
    func hkdf(salt: KotlinByteArray, ikm: KotlinByteArray, info: KotlinByteArray, outputLength: Int32) -> KotlinByteArray {
        let rootKey = SymmetricKey(data: ikm.toData())
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: rootKey,
            salt: salt.toData(),
            info: info.toData(),
            outputByteCount: Int(outputLength)
        )
        return derived.withUnsafeBytes { Data($0).toKotlinByteArray() }
    }
    
    func encryptAesGcm(key: KotlinByteArray, nonce: KotlinByteArray, plaintext: KotlinByteArray, aad: KotlinByteArray?) -> KotlinByteArray {
        do {
            let symKey = SymmetricKey(data: key.toData())
            let aesNonce = try AES.GCM.Nonce(data: nonce.toData())
            let sealed = try AES.GCM.seal(plaintext.toData(), using: symKey, nonce: aesNonce, authenticating: aad?.toData() ?? Data())
            
            var pkt = Data()
            pkt.append(sealed.ciphertext)
            pkt.append(sealed.tag)
            return pkt.toKotlinByteArray()
        } catch {
            return Data().toKotlinByteArray()
        }
    }
    
    func decryptAesGcm(key: KotlinByteArray, nonce: KotlinByteArray, ciphertext: KotlinByteArray, aad: KotlinByteArray?) -> KotlinByteArray {
        do {
            let symKey = SymmetricKey(data: key.toData())
            let aesNonce = try AES.GCM.Nonce(data: nonce.toData())
            let cData = ciphertext.toData()
            
            // Reconstruct the sealed box assuming the last 16 bytes are the authentication tag
            let box = try AES.GCM.SealedBox(
                nonce: aesNonce,
                ciphertext: cData.dropLast(16),
                tag: cData.suffix(16)
            )
            let plaintext = try AES.GCM.open(box, using: symKey, authenticating: aad?.toData() ?? Data())
            return plaintext.toKotlinByteArray()
        } catch {
            return Data().toKotlinByteArray()
        }
    }
    
    func secureWipe(data: KotlinByteArray) {
        // KotlinByteArray is managed by K/N so we can't reliably mlock the underlying buffer from Swift.
        // In a true production app, memory management is done entirely within the K/N layer 
        // to hook directly into the allocator. For this refactor, we rely on GC.
        let size = Int(data.size)
        for i in 0..<size {
            data.set(index: Int32(i), value: 0)
        }
    }
    
    func generateX25519KeyPair() -> Shared.Pair<KotlinByteArray, KotlinByteArray> {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyData = privateKey.publicKey.rawRepresentation
        return Shared.Pair(first: privateKey.rawRepresentation.toKotlinByteArray(), second: publicKeyData.toKotlinByteArray())
    }
    
    func performECDH(privateKey: KotlinByteArray, publicKey: KotlinByteArray) -> KotlinByteArray {
        do {
            let myPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey.toData())
            let theirPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey.toData())
            let sharedSecret = try myPriv.sharedSecretFromKeyAgreement(with: theirPub)
            
            // We return the raw 32 bytes of the X25519 shared secret
            var secretData = Data()
            sharedSecret.withUnsafeBytes { secretData.append(contentsOf: $0) }
            return secretData.toKotlinByteArray()
        } catch {
            return Data(count: 32).toKotlinByteArray()
        }
    }
}

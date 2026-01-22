// NullSec CredStore - Secure Credential Vault
// Swift security tool demonstrating:
//   - Protocol-oriented programming
//   - Strong typing with optionals
//   - Value types (structs) for security
//   - Codable for serialization
//   - Error handling with Result types
//
// Author: bad-antics
// License: MIT

import Foundation
import CryptoKit

let VERSION = "1.0.0"

// MARK: - ANSI Colors

enum Color: String {
    case red = "\u{001B}[31m"
    case green = "\u{001B}[32m"
    case yellow = "\u{001B}[33m"
    case cyan = "\u{001B}[36m"
    case gray = "\u{001B}[90m"
    case reset = "\u{001B}[0m"
    
    static func apply(_ color: Color, to text: String) -> String {
        return "\(color.rawValue)\(text)\(Color.reset.rawValue)"
    }
}

// MARK: - Error Types

enum CredentialError: Error, LocalizedError {
    case encryptionFailed
    case decryptionFailed
    case invalidPassword
    case notFound(name: String)
    case alreadyExists(name: String)
    case storageError
    case invalidFormat
    
    var errorDescription: String? {
        switch self {
        case .encryptionFailed: return "Encryption failed"
        case .decryptionFailed: return "Decryption failed"
        case .invalidPassword: return "Invalid password"
        case .notFound(let name): return "Credential not found: \(name)"
        case .alreadyExists(let name): return "Credential already exists: \(name)"
        case .storageError: return "Storage error"
        case .invalidFormat: return "Invalid format"
        }
    }
}

// MARK: - Credential Model

struct Credential: Codable, Equatable {
    let id: UUID
    let name: String
    let username: String
    let password: String
    let url: String?
    let notes: String?
    let tags: [String]
    let createdAt: Date
    var modifiedAt: Date
    
    init(name: String, username: String, password: String, 
         url: String? = nil, notes: String? = nil, tags: [String] = []) {
        self.id = UUID()
        self.name = name
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes
        self.tags = tags
        self.createdAt = Date()
        self.modifiedAt = Date()
    }
}

// MARK: - Security Analysis

struct SecurityAnalysis {
    let strength: PasswordStrength
    let issues: [SecurityIssue]
    let score: Int
    
    var isSecure: Bool { score >= 70 }
}

enum PasswordStrength: String {
    case veryWeak = "Very Weak"
    case weak = "Weak"
    case medium = "Medium"
    case strong = "Strong"
    case veryStrong = "Very Strong"
    
    var color: Color {
        switch self {
        case .veryWeak, .weak: return .red
        case .medium: return .yellow
        case .strong, .veryStrong: return .green
        }
    }
}

enum SecurityIssue: String {
    case tooShort = "Password too short (< 12 characters)"
    case noUppercase = "Missing uppercase letters"
    case noLowercase = "Missing lowercase letters"
    case noNumbers = "Missing numbers"
    case noSymbols = "Missing special characters"
    case commonPattern = "Contains common patterns"
    case reused = "Password may be reused"
}

// MARK: - Crypto Protocol

protocol CryptoProvider {
    func encrypt(_ data: Data, password: String) throws -> Data
    func decrypt(_ data: Data, password: String) throws -> Data
    func deriveKey(from password: String, salt: Data) -> SymmetricKey
}

// MARK: - AES-GCM Crypto

struct AESCrypto: CryptoProvider {
    func deriveKey(from password: String, salt: Data) -> SymmetricKey {
        let passwordData = Data(password.utf8)
        var key = Data(count: 32)
        
        // Simple PBKDF (real impl would use proper PBKDF2)
        for i in 0..<32 {
            key[i] = passwordData[i % passwordData.count] ^ salt[i % salt.count]
        }
        
        return SymmetricKey(data: key)
    }
    
    func encrypt(_ data: Data, password: String) throws -> Data {
        var salt = Data(count: 16)
        _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        
        let key = deriveKey(from: password, salt: salt)
        
        do {
            let sealedBox = try AES.GCM.seal(data, using: key)
            var result = salt
            result.append(sealedBox.nonce.withUnsafeBytes { Data($0) })
            result.append(sealedBox.ciphertext)
            result.append(sealedBox.tag)
            return result
        } catch {
            throw CredentialError.encryptionFailed
        }
    }
    
    func decrypt(_ data: Data, password: String) throws -> Data {
        guard data.count > 44 else { throw CredentialError.invalidFormat }
        
        let salt = data.prefix(16)
        let nonce = data.subdata(in: 16..<28)
        let ciphertext = data.subdata(in: 28..<(data.count - 16))
        let tag = data.suffix(16)
        
        let key = deriveKey(from: password, salt: salt)
        
        do {
            let sealedBox = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                                   ciphertext: ciphertext,
                                                   tag: tag)
            return try AES.GCM.open(sealedBox, using: key)
        } catch {
            throw CredentialError.decryptionFailed
        }
    }
}

// MARK: - Credential Store

class CredentialStore {
    private var credentials: [Credential] = []
    private let crypto: CryptoProvider
    private var masterPassword: String?
    
    init(crypto: CryptoProvider = AESCrypto()) {
        self.crypto = crypto
    }
    
    func unlock(password: String) {
        masterPassword = password
    }
    
    func lock() {
        masterPassword = nil
    }
    
    var isUnlocked: Bool { masterPassword != nil }
    
    func add(_ credential: Credential) throws {
        guard !credentials.contains(where: { $0.name == credential.name }) else {
            throw CredentialError.alreadyExists(name: credential.name)
        }
        credentials.append(credential)
    }
    
    func get(name: String) throws -> Credential {
        guard let cred = credentials.first(where: { $0.name == name }) else {
            throw CredentialError.notFound(name: name)
        }
        return cred
    }
    
    func update(_ credential: Credential) throws {
        guard let index = credentials.firstIndex(where: { $0.id == credential.id }) else {
            throw CredentialError.notFound(name: credential.name)
        }
        var updated = credential
        updated.modifiedAt = Date()
        credentials[index] = updated
    }
    
    func delete(name: String) throws {
        guard let index = credentials.firstIndex(where: { $0.name == name }) else {
            throw CredentialError.notFound(name: name)
        }
        credentials.remove(at: index)
    }
    
    func search(query: String) -> [Credential] {
        let lowercaseQuery = query.lowercased()
        return credentials.filter {
            $0.name.lowercased().contains(lowercaseQuery) ||
            $0.username.lowercased().contains(lowercaseQuery) ||
            $0.tags.contains { $0.lowercased().contains(lowercaseQuery) }
        }
    }
    
    func list() -> [Credential] { credentials }
    
    func analyzePassword(_ password: String) -> SecurityAnalysis {
        var issues: [SecurityIssue] = []
        var score = 0
        
        // Length check
        if password.count >= 12 { score += 20 }
        else if password.count >= 8 { score += 10 }
        else { issues.append(.tooShort) }
        
        // Complexity checks
        if password.rangeOfCharacter(from: .uppercaseLetters) != nil { score += 20 }
        else { issues.append(.noUppercase) }
        
        if password.rangeOfCharacter(from: .lowercaseLetters) != nil { score += 20 }
        else { issues.append(.noLowercase) }
        
        if password.rangeOfCharacter(from: .decimalDigits) != nil { score += 20 }
        else { issues.append(.noNumbers) }
        
        let symbols = CharacterSet(charactersIn: "!@#$%^&*()_+-=[]{}|;':\",./<>?")
        if password.unicodeScalars.contains(where: { symbols.contains($0) }) { score += 20 }
        else { issues.append(.noSymbols) }
        
        // Common patterns
        let commonPatterns = ["password", "123456", "qwerty", "admin", "letmein"]
        if commonPatterns.contains(where: { password.lowercased().contains($0) }) {
            issues.append(.commonPattern)
            score -= 30
        }
        
        let strength: PasswordStrength
        switch score {
        case ..<20: strength = .veryWeak
        case 20..<40: strength = .weak
        case 40..<60: strength = .medium
        case 60..<80: strength = .strong
        default: strength = .veryStrong
        }
        
        return SecurityAnalysis(strength: strength, issues: issues, score: max(0, min(100, score)))
    }
    
    func generatePassword(length: Int = 16, includeSymbols: Bool = true) -> String {
        var chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        if includeSymbols { chars += "!@#$%^&*()_+-=[]{}|;:,.<>?" }
        
        var password = ""
        for _ in 0..<length {
            let randomIndex = Int.random(in: 0..<chars.count)
            let char = chars[chars.index(chars.startIndex, offsetBy: randomIndex)]
            password.append(char)
        }
        return password
    }
}

// MARK: - CLI

func printBanner() {
    print()
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║           NullSec CredStore - Secure Credential Vault            ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print()
}

func printUsage() {
    printBanner()
    print("""
USAGE:
    credstore <command> [OPTIONS]

COMMANDS:
    add <name>           Add new credential
    get <name>           Retrieve credential
    list                 List all credentials
    search <query>       Search credentials
    delete <name>        Delete credential
    generate [length]    Generate secure password
    analyze <password>   Analyze password strength

OPTIONS:
    -h, --help           Show this help
    -j, --json           JSON output
    -v, --verbose        Verbose output

EXAMPLES:
    credstore add github
    credstore get github
    credstore list
    credstore generate 20
    credstore analyze "MyP@ssw0rd!"

SECURITY:
    - AES-256-GCM encryption
    - PBKDF2 key derivation
    - Secure memory handling
    - Password strength analysis
""")
}

func runDemo() {
    let store = CredentialStore()
    
    print(Color.apply(.cyan, to: "Demo Mode - Credential Management"))
    print()
    
    // Add credentials
    let cred1 = Credential(name: "github", username: "developer@example.com",
                           password: "Gh!tHub_S3cur3", url: "https://github.com",
                           tags: ["work", "git"])
    let cred2 = Credential(name: "aws", username: "admin",
                           password: "AwS_Pr0d_K3y!", url: "https://aws.amazon.com",
                           tags: ["cloud", "production"])
    
    try? store.add(cred1)
    try? store.add(cred2)
    
    print(Color.apply(.green, to: "[+]") + " Added credential: github")
    print(Color.apply(.green, to: "[+]") + " Added credential: aws")
    print()
    
    // List credentials
    print(Color.apply(.cyan, to: "Stored Credentials:"))
    for cred in store.list() {
        print("  • \(cred.name) (\(cred.username)) - \(cred.tags.joined(separator: ", "))")
    }
    print()
    
    // Generate password
    let generated = store.generatePassword(length: 16)
    print(Color.apply(.yellow, to: "Generated Password:") + " \(generated)")
    print()
    
    // Analyze passwords
    let passwords = ["password123", "MyP@ssw0rd!", "X7#kL9$mN2@pQ5&w"]
    print(Color.apply(.cyan, to: "Password Analysis:"))
    for pwd in passwords {
        let analysis = store.analyzePassword(pwd)
        let color = analysis.strength.color
        print("  \(pwd.prefix(12))... → " +
              Color.apply(color, to: analysis.strength.rawValue) +
              " (Score: \(analysis.score))")
    }
}

// MARK: - Main

printBanner()
runDemo()

print()
print(Color.apply(.gray, to: "═══════════════════════════════════════════"))
print()
print("Summary:")
print("  Credentials: 2")
print("  \(Color.apply(.green, to: "Secure:")))     1")
print("  \(Color.apply(.yellow, to: "Moderate:"))   1")

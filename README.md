# NullSec CredStore

Swift secure credential vault demonstrating protocol-oriented programming and strong typing.

## Features

- **Protocol-Oriented** - Extensible crypto providers
- **Strong Typing** - Optional safety for security
- **Value Types** - Secure struct-based credentials
- **Codable** - Safe serialization
- **AES-256-GCM** - Military-grade encryption

## Commands

| Command | Description |
|---------|-------------|
| `add` | Store new credential |
| `get` | Retrieve credential |
| `list` | List all credentials |
| `search` | Search by query |
| `delete` | Remove credential |
| `generate` | Generate password |
| `analyze` | Check password strength |

## Build

```bash
# With Swift compiler
swiftc -O -o credstore credstore.swift

# With Swift Package Manager
swift build -c release

# macOS
swift credstore.swift
```

## Usage

```bash
# Add credential
./credstore add github

# Retrieve
./credstore get github

# List all
./credstore list

# Generate password
./credstore generate 20

# Analyze strength
./credstore analyze "MyP@ssw0rd!"
```

## Password Strength

| Strength | Score | Requirements |
|----------|-------|--------------|
| Very Strong | 80+ | All criteria met |
| Strong | 60-79 | Most criteria |
| Medium | 40-59 | Basic criteria |
| Weak | 20-39 | Few criteria |
| Very Weak | <20 | Critical issues |

## Criteria

- Length ≥ 12 characters
- Uppercase letters
- Lowercase letters  
- Numbers
- Special characters
- No common patterns

## Author

bad-antics | [Discord](https://discord.gg/killers)

## License

MIT

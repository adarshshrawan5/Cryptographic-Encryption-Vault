
# Cryptographic Encryption Vault

## Project Overview

The Cryptographic Encryption Vault is a Python-based
directory encryption and decryption tool.

It protects files using AES-256-GCM authenticated
encryption and Scrypt-based key derivation.

## Features

- Recursive directory scanning
- AES-256-GCM encryption
- Secure master key generation
- Scrypt key derivation
- Master passphrase protection
- Encrypted key file backup
- File integrity verification
- Corruption detection
- Safe directory restoration
- Execution logging

## Technologies Used

- Python 3
- Cryptography Library
- AES-256-GCM
- Scrypt
- JSON
- Logging

## Installation

Install dependencies:

pip install -r requirements.txt

## Usage

### 1. Initialize the vault

python vault.py init --key vault_storage/vault.key

### 2. Create a key backup

python vault.py backup --key vault_storage/vault.key --destination vault_storage/backups

### 3. Encrypt a directory

python vault.py encrypt --source data/original --destination vault_storage/encrypted --key vault_storage/vault.key

### 4. Decrypt a directory

python vault.py decrypt --source vault_storage/encrypted --destination data/restored --key vault_storage/vault.key

## Security

- AES-256-GCM provides confidentiality and integrity.
- Scrypt derives a wrapping key from the master passphrase.
- Random salts and nonces are generated securely.
- The master key is stored in wrapped form.
- Original files are preserved.
- Corrupted encrypted files are rejected.

## Conclusion

This project demonstrates secure file encryption,
key management, encrypted backups, and data restoration
using modern cryptographic techniques.

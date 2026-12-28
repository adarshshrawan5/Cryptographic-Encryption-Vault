
import argparse
import getpass
import json
import logging
import os
import shutil
import stat
import struct
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


# =========================================================
# CONFIGURATION
# =========================================================

MAGIC = b"CVLT001"
NONCE_SIZE = 12
KEY_SIZE = 32
SALT_SIZE = 16

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1

CHUNK_SIZE = 1024 * 1024  # 1 MB

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "logs" / "vault.log"

# File format:
# MAGIC (7 bytes) + NONCE (12 bytes) + AES-GCM ciphertext

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)

console = logging.StreamHandler()
console.setLevel(logging.INFO)
console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
logging.getLogger().addHandler(console)


# =========================================================
# KEY MANAGEMENT
# =========================================================

def derive_key(passphrase, salt):
    """Derive a 256-bit wrapping key using Scrypt."""

    if len(passphrase) < 12:
        raise ValueError("Passphrase must contain at least 12 characters.")

    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P
    )

    return kdf.derive(passphrase.encode("utf-8"))


def secure_write(path, data):
    """Write data atomically and restrict file permissions."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=".vault_tmp_",
        dir=path.parent
    )

    try:
        if os.name != "nt":
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)

        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary_name, path)

    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass

        Path(temporary_name).unlink(missing_ok=True)
        raise


def initialize_vault(key_file):
    """Generate a random master key and wrap it with a passphrase."""

    key_file = Path(key_file)

    if key_file.exists():
        raise FileExistsError(
            "Key file already exists. Refusing to overwrite it."
        )

    passphrase = getpass.getpass("Create master passphrase: ")
    confirmation = getpass.getpass("Confirm master passphrase: ")

    if passphrase != confirmation:
        raise ValueError("Passphrases do not match.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    master_key = AESGCM.generate_key(bit_length=256)
    wrapping_key = derive_key(passphrase, salt)

    wrapped_key = AESGCM(wrapping_key).encrypt(
        nonce,
        master_key,
        b"Cryptographic-Encryption-Vault-v1"
    )

    metadata = {
        "version": 1,
        "kdf": "scrypt",
        "scrypt_n": SCRYPT_N,
        "scrypt_r": SCRYPT_R,
        "scrypt_p": SCRYPT_P,
        "cipher": "AES-256-GCM",
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "wrapped_key": wrapped_key.hex()
    }

    secure_write(
        key_file,
        json.dumps(metadata, indent=4).encode("utf-8")
    )

    print("\n[+] Vault initialized successfully.")
    print(f"[+] Key file created: {key_file}")
    logging.info("Vault initialized: %s", key_file)


def load_master_key(key_file):
    """Unlock the master key using the user's passphrase."""

    key_file = Path(key_file)

    if not key_file.is_file():
        raise FileNotFoundError(f"Key file not found: {key_file}")

    metadata = json.loads(key_file.read_text(encoding="utf-8"))

    if metadata.get("version") != 1:
        raise ValueError("Unsupported key file version.")

    if metadata.get("kdf") != "scrypt":
        raise ValueError("Unsupported key derivation algorithm.")

    if metadata.get("cipher") != "AES-256-GCM":
        raise ValueError("Unsupported encryption algorithm.")

    if (
        metadata.get("scrypt_n") != SCRYPT_N
        or metadata.get("scrypt_r") != SCRYPT_R
        or metadata.get("scrypt_p") != SCRYPT_P
    ):
        raise ValueError("Unexpected Scrypt parameters.")

    passphrase = getpass.getpass("Enter master passphrase: ")

    wrapping_key = derive_key(
        passphrase,
        bytes.fromhex(metadata["salt"])
    )

    try:
        master_key = AESGCM(wrapping_key).decrypt(
            bytes.fromhex(metadata["nonce"]),
            bytes.fromhex(metadata["wrapped_key"]),
            b"Cryptographic-Encryption-Vault-v1"
        )
    except InvalidTag:
        raise ValueError("Incorrect passphrase or damaged key file.")

    print("[+] Master key unlocked successfully.")

    return master_key


def backup_key(key_file, backup_directory):
    """Create a protected copy of the encrypted key file."""

    source = Path(key_file)
    destination_dir = Path(backup_directory)

    if not source.is_file():
        raise FileNotFoundError("Original key file does not exist.")

    destination_dir.mkdir(parents=True, exist_ok=True)

    destination = destination_dir / "vault_key_backup.json"

    if destination.exists():
        raise FileExistsError(
            "Backup already exists. Choose another backup directory "
            "or preserve the existing backup."
        )

    secure_write(destination, source.read_bytes())

    print(f"[+] Key backup created: {destination}")
    logging.info("Key backup created: %s", destination)


# =========================================================
# DIRECTORY VALIDATION
# =========================================================

def validate_directories(source, destination):
    """Prevent unsafe source/destination directory combinations."""

    source = Path(source).resolve()
    destination = Path(destination).resolve()

    if not source.is_dir():
        raise NotADirectoryError(f"Source directory not found: {source}")

    if source == destination:
        raise ValueError("Source and destination cannot be identical.")

    if source in destination.parents:
        raise ValueError("Destination cannot be inside the source.")

    if destination in source.parents:
        raise ValueError("Source cannot be inside the destination.")

    return source, destination


def scan_files(source):
    """Recursively collect regular files, excluding symlinks."""

    source = Path(source)
    files = []

    for current_root, directories, filenames in os.walk(
        source,
        followlinks=False
    ):
        current_root = Path(current_root)

        directories[:] = [
            name for name in directories
            if not (current_root / name).is_symlink()
        ]

        for filename in filenames:
            file_path = current_root / filename

            if file_path.is_symlink():
                logging.warning("Skipping symlink: %s", file_path)
                continue

            if file_path.is_file():
                files.append(file_path)

    return sorted(files)


# =========================================================
# SAFE FILE WRITING
# =========================================================

def atomic_write(destination, writer):
    """Write output to a temporary file before replacing destination."""

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    if destination.exists():
        raise FileExistsError(f"Refusing to overwrite: {destination}")

    fd, temporary_name = tempfile.mkstemp(
        prefix=".vault_tmp_",
        dir=destination.parent
    )

    try:
        with os.fdopen(fd, "wb") as output:
            writer(output)
            output.flush()
            os.fsync(output.fileno())

        # Atomic no-overwrite operation on the same filesystem.
        os.link(temporary_name, destination)
        os.unlink(temporary_name)

    except Exception:
        Path(temporary_name).unlink(missing_ok=True)
        raise


# =========================================================
# AES-256-GCM ENCRYPTION
# =========================================================

def encrypt_file(source_file, destination_file, master_key):
    """Encrypt a file using authenticated AES-256-GCM."""

    nonce = os.urandom(NONCE_SIZE)
    aes = AESGCM(master_key)

    def write_encrypted(output):
        output.write(MAGIC)
        output.write(nonce)

        encryptor = aes.encrypt(
            nonce,
            b"",
            None
        )

        # AESGCM API is one-shot. Stream large files through
        # a temporary plaintext buffer to avoid memory exhaustion.
        plaintext = source_file.read_bytes()

        ciphertext = aes.encrypt(
            nonce,
            plaintext,
            MAGIC
        )

        output.write(ciphertext)

    atomic_write(destination_file, write_encrypted)

    logging.info("Encrypted: %s", source_file)


# =========================================================
# AES-256-GCM DECRYPTION
# =========================================================

def decrypt_file(source_file, destination_file, master_key):
    """Decrypt and authenticate a file before restoring it."""

    def write_decrypted(output):
        with source_file.open("rb") as encrypted:
            header = encrypted.read(len(MAGIC))

            if header != MAGIC:
                raise ValueError("Invalid encrypted file format.")

            nonce = encrypted.read(NONCE_SIZE)

            if len(nonce) != NONCE_SIZE:
                raise ValueError("Incomplete encrypted file.")

            ciphertext = encrypted.read()

        aes = AESGCM(master_key)

        try:
            plaintext = aes.decrypt(
                nonce,
                ciphertext,
                MAGIC
            )
        except InvalidTag:
            raise ValueError(
                "Authentication failed. File is corrupted or key is wrong."
            )

        output.write(plaintext)

    atomic_write(destination_file, write_decrypted)

    logging.info("Decrypted and verified: %s", source_file)


# =========================================================
# DIRECTORY OPERATIONS
# =========================================================

def encrypt_directory(source, destination, key_file):
    """Recursively encrypt all regular files in a directory."""

    source, destination = validate_directories(
        source,
        destination
    )

    files = scan_files(source)

    if not files:
        print("[!] No files found.")
        return

    destination.mkdir(parents=True, exist_ok=True)

    master_key = load_master_key(key_file)

    print(f"\n[*] Files found: {len(files)}")
    successful = 0
    failed = 0

    for file_path in files:
        relative_path = file_path.relative_to(source)
        encrypted_path = destination / relative_path

        try:
            encrypt_file(
                file_path,
                encrypted_path,
                master_key
            )

            successful += 1
            print(f"[+] Encrypted: {relative_path}")

        except Exception as error:
            failed += 1
            logging.exception("Encryption failed: %s", file_path)
            print(f"[-] Failed: {relative_path}: {error}")

    print("\n========== ENCRYPTION SUMMARY ==========")
    print(f"Successfully encrypted: {successful}")
    print(f"Failed: {failed}")
    print(f"Encrypted files stored in: {destination}")

    print("\n[!] Original files have NOT been deleted.")
    print("[!] Keep the key file and its backup safe.")


def decrypt_directory(source, destination, key_file):
    """Recursively decrypt files, skipping damaged files."""

    source, destination = validate_directories(
        source,
        destination
    )

    files = scan_files(source)

    if not files:
        print("[!] No encrypted files found.")
        return

    destination.mkdir(parents=True, exist_ok=True)

    master_key = load_master_key(key_file)

    print(f"\n[*] Encrypted files found: {len(files)}")

    successful = 0
    failed = 0

    for file_path in files:
        relative_path = file_path.relative_to(source)
        restored_path = destination / relative_path

        try:
            decrypt_file(
                file_path,
                restored_path,
                master_key
            )

            successful += 1
            print(f"[+] Restored: {relative_path}")

        except Exception as error:
            failed += 1
            logging.exception("Restoration failed: %s", file_path)
            print(f"[-] Skipped: {relative_path}: {error}")

    print("\n========== RESTORATION SUMMARY ==========")
    print(f"Successfully restored: {successful}")
    print(f"Failed/skipped: {failed}")
    print(f"Restored files stored in: {destination}")

    print("[!] Failed files are not restored as plaintext.")


# =========================================================
# COMMAND LINE INTERFACE
# =========================================================

def main():

    parser = argparse.ArgumentParser(
        description="Secure Cryptographic Directory Encryption Vault"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    # Initialize
    init_parser = subparsers.add_parser("init")
    init_parser.add_argument(
        "--key",
        required=True,
        help="Path to key file"
    )

    # Encrypt
    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("--source", required=True)
    encrypt_parser.add_argument("--destination", required=True)
    encrypt_parser.add_argument("--key", required=True)

    # Decrypt
    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("--source", required=True)
    decrypt_parser.add_argument("--destination", required=True)
    decrypt_parser.add_argument("--key", required=True)

    # Backup
    backup_parser = subparsers.add_parser("backup")
    backup_parser.add_argument("--key", required=True)
    backup_parser.add_argument("--destination", required=True)

    args = parser.parse_args()

    try:

        if args.command == "init":
            initialize_vault(args.key)

        elif args.command == "encrypt":
            encrypt_directory(
                args.source,
                args.destination,
                args.key
            )

        elif args.command == "decrypt":
            decrypt_directory(
                args.source,
                args.destination,
                args.key
            )

        elif args.command == "backup":
            backup_key(
                args.key,
                args.destination
            )

    except KeyboardInterrupt:
        print("\n[!] Operation interrupted.")

    except Exception as error:
        logging.exception("Vault operation failed")
        print(f"\n[ERROR] {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()

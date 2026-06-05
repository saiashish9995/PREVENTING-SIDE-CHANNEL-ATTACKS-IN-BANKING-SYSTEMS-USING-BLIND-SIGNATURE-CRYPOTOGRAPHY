from __future__ import annotations

from pathlib import Path

from Crypto.PublicKey import RSA


class BlindSignatureService:
    def __init__(self, key_path: Path, key_bits: int = 2048) -> None:
        self.key_path = key_path
        self.key_bits = key_bits
        self._key: RSA.RsaKey | None = None

    @property
    def key(self) -> RSA.RsaKey:
        if self._key is None:
            self._key = self._load_or_create_key()
        return self._key

    def _load_or_create_key(self) -> RSA.RsaKey:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        if self.key_path.exists():
            return RSA.import_key(self.key_path.read_bytes())

        key = RSA.generate(self.key_bits)
        self.key_path.write_bytes(key.export_key())
        return key

    @property
    def modulus(self) -> int:
        return int(self.key.n)

    @property
    def exponent(self) -> int:
        return int(self.key.e)

    @property
    def private_exponent(self) -> int:
        return int(self.key.d)

    def public_components(self) -> dict[str, str]:
        return {
            "n": format(self.modulus, "x"),
            "e": format(self.exponent, "x"),
        }

    def sign_blinded_hex(self, blinded_hex: str) -> str:
        blinded_int = self._normalize_hex_to_int(blinded_hex)
        if blinded_int <= 0 or blinded_int >= self.modulus:
            raise ValueError("Blinded message is outside the RSA modulus range.")
        signature = pow(blinded_int, self.private_exponent, self.modulus)
        return format(signature, "x")

    def verify_signature_hex(self, message_hex: str, signature_hex: str) -> bool:
        message_int = self._normalize_hex_to_int(message_hex)
        signature_int = self._normalize_hex_to_int(signature_hex)
        recovered = pow(signature_int, self.exponent, self.modulus)
        return recovered == message_int

    @staticmethod
    def _normalize_hex_to_int(value: str) -> int:
        cleaned = value.lower().replace("0x", "").strip()
        if not cleaned:
            raise ValueError("Hex value cannot be empty.")
        return int(cleaned, 16)

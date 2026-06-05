function setStatus(element, message, kind = "info") {
  element.textContent = message;
  element.className = `inline-status ${kind}`;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function toBase64(bytes) {
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return window.btoa(binary);
}

function hexToBigInt(hex) {
  return BigInt(`0x${hex}`);
}

function bigIntToHex(value) {
  return value.toString(16);
}

function modPow(base, exponent, modulus) {
  let result = 1n;
  let factor = base % modulus;
  let power = exponent;
  while (power > 0n) {
    if (power & 1n) {
      result = (result * factor) % modulus;
    }
    factor = (factor * factor) % modulus;
    power >>= 1n;
  }
  return result;
}

function gcd(left, right) {
  let a = left;
  let b = right;
  while (b !== 0n) {
    [a, b] = [b, a % b];
  }
  return a;
}

function modInverse(value, modulus) {
  let [oldR, r] = [value, modulus];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const quotient = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }
  if (oldR !== 1n) {
    throw new Error("Unable to derive modular inverse for blinding factor.");
  }
  return (oldS % modulus + modulus) % modulus;
}

function randomCoprime(modulus) {
  const byteLength = Math.ceil(modulus.toString(16).length / 2);
  while (true) {
    const bytes = new Uint8Array(byteLength);
    crypto.getRandomValues(bytes);
    const candidate = (hexToBigInt(bytesToHex(bytes)) % (modulus - 3n)) + 2n;
    if (gcd(candidate, modulus) === 1n) {
      return candidate;
    }
  }
}

async function sha256Hex(value) {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

async function deriveKey(passphrase, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 200000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
}

async function encryptIdentity(payload, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return {
    ciphertext: toBase64(new Uint8Array(ciphertext)),
    iv: toBase64(iv),
    salt: toBase64(salt),
  };
}

function maskAadhaar(aadhaar) {
  return `XXXX-XXXX-${aadhaar.slice(-4)}`;
}

function maskDob(dob) {
  return `XX-XX-${dob.slice(-4)}`;
}

async function fetchPublicKey() {
  const response = await fetch("/api/public-key");
  if (!response.ok) {
    throw new Error("Unable to fetch blind-signature public key.");
  }
  return response.json();
}

async function blindCommitment(commitmentHashHex, publicKey) {
  const modulus = hexToBigInt(publicKey.n);
  const exponent = hexToBigInt(publicKey.e);
  const commitment = hexToBigInt(commitmentHashHex);
  const blindingFactor = randomCoprime(modulus);
  const blindedMessage = (commitment * modPow(blindingFactor, exponent, modulus)) % modulus;

  const response = await fetch("/api/blind-sign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ blinded_message: bigIntToHex(blindedMessage) }),
  });

  const payload = await response.json();
  if (!response.ok || !payload.ok) {
    throw new Error(payload.message || "Blind-signature request failed.");
  }

  const blindedSignature = hexToBigInt(payload.blind_signature);
  const inverse = modInverse(blindingFactor, modulus);
  const signature = (blindedSignature * inverse) % modulus;
  return bigIntToHex(signature);
}

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("registration-form");
  const status = document.getElementById("registration-status");
  if (!form || !status) {
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = form.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    setStatus(status, "Protecting identity locally and requesting blind signature...", "info");

    try {
      const formData = new FormData(form);
      const aadhaar = String(formData.get("aadhaar") || "").replace(/\D/g, "");
      const dob = String(formData.get("dob") || "").trim();
      const upiPin = String(formData.get("upi_pin") || "").replace(/\D/g, "");
      const vaultPassphrase = String(formData.get("vault_passphrase") || "");

      if (aadhaar.length !== 12) {
        throw new Error("Sample Aadhaar number must contain exactly 12 digits.");
      }
      if (!dob) {
        throw new Error("Date of birth is required.");
      }
      if (upiPin.length !== 4) {
        throw new Error("UPI PIN must contain exactly 4 digits.");
      }
      if (vaultPassphrase.length < 8) {
        throw new Error("Privacy passphrase must be at least 8 characters.");
      }

      const publicKey = await fetchPublicKey();
      const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
      const nonce = bytesToHex(nonceBytes);
      const paddedCommitment = `${aadhaar.padEnd(16, "#")}|${dob.padEnd(16, "#")}|${nonce}`;
      const commitmentHash = await sha256Hex(paddedCommitment);
      const blindSignature = await blindCommitment(commitmentHash, publicKey);

      const encryptedIdentity = await encryptIdentity(
        { aadhaar, dob, nonce, commitmentHash, blindSignature },
        vaultPassphrase,
      );

      const payload = {
        full_name: String(formData.get("full_name") || "").trim(),
        email: String(formData.get("email") || "").trim(),
        password: String(formData.get("password") || ""),
        upi_handle: String(formData.get("upi_handle") || "").trim(),
        upi_pin: upiPin,
        encrypted_identity: encryptedIdentity.ciphertext,
        identity_iv: encryptedIdentity.iv,
        identity_salt: encryptedIdentity.salt,
        identity_nonce: nonce,
        identity_commitment_hash: commitmentHash,
        blind_signature: blindSignature,
        aadhaar_mask: maskAadhaar(aadhaar),
        dob_mask: maskDob(dob),
      };

      const response = await fetch("/api/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      if (!response.ok || !result.ok) {
        throw new Error(result.message || "Registration failed.");
      }

      setStatus(status, "Secure account created. Redirecting to the dashboard...", "success");
      window.setTimeout(() => {
        window.location.href = result.redirect_url;
      }, 600);
    } catch (error) {
      setStatus(status, error.message || "Registration failed.", "error");
    } finally {
      submitButton.disabled = false;
    }
  });
});

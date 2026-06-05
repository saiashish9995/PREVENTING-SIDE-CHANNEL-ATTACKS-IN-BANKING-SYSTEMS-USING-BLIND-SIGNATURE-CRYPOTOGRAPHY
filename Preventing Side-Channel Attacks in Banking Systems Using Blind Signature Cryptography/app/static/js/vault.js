function setVaultStatus(message, kind = "info") {
  const status = document.getElementById("vault-status");
  if (!status) {
    return;
  }
  status.textContent = message;
  status.className = `inline-status ${kind}`;
}

function fromBase64(value) {
  const binary = window.atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBigInt(hex) {
  return BigInt(`0x${hex}`);
}

function normalizeHex(value) {
  return value.toLowerCase().replace(/^0+/, "") || "0";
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

async function deriveDecryptKey(passphrase, salt) {
  const material = await crypto.subtle.importKey(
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
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("vault-form");
  const payload = document.getElementById("vault-payload");
  const output = document.getElementById("vault-output");
  if (!form || !payload || !output) {
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = form.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    setVaultStatus("Decrypting identity bundle locally...", "info");

    try {
      const formData = new FormData(form);
      const passphrase = String(formData.get("vault_passphrase") || "");
      const iv = fromBase64(payload.dataset.iv);
      const salt = fromBase64(payload.dataset.salt);
      const ciphertext = fromBase64(payload.dataset.ciphertext);
      const key = await deriveDecryptKey(passphrase, salt);
      const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
      const data = JSON.parse(new TextDecoder().decode(plaintext));

      output.querySelector('[data-field="aadhaar"]').textContent = data.aadhaar;
      output.querySelector('[data-field="dob"]').textContent = data.dob;
      output.querySelector('[data-field="nonce"]').textContent = data.nonce;
      output.hidden = false;

      const publicKeyResponse = await fetch("/api/public-key");
      const publicKey = await publicKeyResponse.json();
      const recovered = modPow(
        hexToBigInt(payload.dataset.signature),
        hexToBigInt(publicKey.e),
        hexToBigInt(publicKey.n),
      ).toString(16);
      const verified = normalizeHex(recovered) === normalizeHex(payload.dataset.commitment);
      setVaultStatus(
        verified
          ? "Vault opened locally and blind signature verified with the public key."
          : "Vault opened, but the blind signature did not verify.",
        verified ? "success" : "error",
      );
    } catch (error) {
      setVaultStatus("Unable to decrypt the local vault. Check the passphrase.", "error");
    } finally {
      submitButton.disabled = false;
    }
  });
});

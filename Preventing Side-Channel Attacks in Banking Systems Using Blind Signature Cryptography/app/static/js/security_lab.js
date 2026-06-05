function updateLabStatus(message, kind = "info") {
  const status = document.getElementById("security-lab-status");
  if (!status) {
    return;
  }
  status.textContent = message;
  status.className = `inline-status ${kind}`;
}

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("security-lab-form");
  if (!form) {
    return;
  }

  const channelInput = form.querySelector('input[name="channel"]');
  const segments = form.querySelectorAll(".segment");

  segments.forEach((segment) => {
    segment.addEventListener("click", () => {
      segments.forEach((item) => item.classList.remove("active"));
      segment.classList.add("active");
      channelInput.value = segment.dataset.channel;
    });
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    updateLabStatus("Writing demo log entry...", "info");

    try {
      const formData = new FormData(form);
      const payload = {
        sample_aadhaar: String(formData.get("sample_aadhaar") || "").trim(),
        sample_dob: String(formData.get("sample_dob") || "").trim(),
        channel: String(formData.get("channel") || "secure"),
      };

      const response = await fetch("/api/security-lab/log", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      if (!response.ok || !result.ok) {
        throw new Error(result.message || "Unable to write demo log entry.");
      }
      updateLabStatus(result.message, "success");
      window.setTimeout(() => {
        window.location.reload();
      }, 900);
    } catch (error) {
      updateLabStatus(error.message || "Unable to write demo log entry.", "error");
    } finally {
      button.disabled = false;
    }
  });
});

function biometricStatus(message, kind = "info") {
  const status = document.getElementById("biometric-status");
  if (!status) {
    return;
  }
  status.textContent = message;
  status.className = `inline-status ${kind}`;
}

function sleep(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

document.addEventListener("DOMContentLoaded", () => {
  const video = document.getElementById("camera-feed");
  const canvas = document.getElementById("capture-canvas");
  const startButton = document.getElementById("start-camera");
  const captureEnrollmentButton = document.getElementById("capture-enrollment");
  const verifyButton = document.getElementById("verify-face");

  if (!video || !canvas) {
    return;
  }

  let stream;

  async function waitForVideoReady() {
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      if (video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA && video.videoWidth > 0 && video.videoHeight > 0) {
        return;
      }
      await sleep(120);
    }
    throw new Error("Camera started, but no video frames were received. Please restart the camera.");
  }

  async function startCamera() {
    if (stream) {
      await waitForVideoReady();
      return stream;
    }
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "user", width: { ideal: 960 }, height: { ideal: 720 } },
      audio: false,
    });
    video.srcObject = stream;
    await video.play();
    await waitForVideoReady();
    await sleep(350);
    biometricStatus("Camera is live. Keep your face centered in the frame.", "info");
    return stream;
  }

  function captureFrame() {
    if (!video.videoWidth || !video.videoHeight) {
      throw new Error("The webcam frame is not ready yet. Start the camera and wait a moment.");
    }
    const context = canvas.getContext("2d");
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    context.drawImage(video, 0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/jpeg", 0.92);
  }

  if (startButton) {
    startButton.addEventListener("click", async () => {
      try {
        startButton.disabled = true;
        await startCamera();
      } catch (error) {
        biometricStatus("Unable to access the camera. Check browser permissions.", "error");
      } finally {
        startButton.disabled = false;
      }
    });
  }

  if (captureEnrollmentButton) {
    captureEnrollmentButton.addEventListener("click", async () => {
      try {
        captureEnrollmentButton.disabled = true;
        await startCamera();
        const frames = [];
        const enrollmentFrameCount = 7;
        for (let index = 0; index < enrollmentFrameCount; index += 1) {
          biometricStatus(`Capturing enrollment frame ${index + 1} of ${enrollmentFrameCount}...`, "info");
          frames.push(captureFrame());
          await sleep(520);
        }
        const status = document.getElementById("biometric-status");
        const response = await fetch("/api/biometrics/enroll", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            frames,
            next_url: status?.dataset.nextUrl,
          }),
        });
        const payload = await response.json();
        if (!response.ok || !payload.ok) {
          throw new Error(payload.message || "Enrollment failed.");
        }
        biometricStatus("Biometric enrollment completed. Redirecting...", "success");
        window.setTimeout(() => {
          window.location.href = payload.redirect_url;
        }, 700);
      } catch (error) {
        biometricStatus(error.message || "Enrollment failed.", "error");
      } finally {
        captureEnrollmentButton.disabled = false;
      }
    });
  }

  if (verifyButton) {
    verifyButton.addEventListener("click", async () => {
      try {
        verifyButton.disabled = true;
        await startCamera();
        biometricStatus("Capturing live frame for transaction verification...", "info");
        const frame = captureFrame();
        const reference = verifyButton.dataset.reference;
        const response = await fetch(`/api/biometrics/verify/${reference}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ frame }),
        });
        const payload = await response.json();
        if (!response.ok || !payload.ok) {
          throw new Error(payload.message || "Verification failed.");
        }
        biometricStatus(payload.message || "Verification passed. Redirecting...", "success");
        window.setTimeout(() => {
          window.location.href = payload.redirect_url;
        }, 700);
      } catch (error) {
        biometricStatus(error.message || "Verification failed.", "error");
      } finally {
        verifyButton.disabled = false;
      }
    });
  }
});

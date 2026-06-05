from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Iterable

import cv2
import numpy as np
from PIL import Image


CASCADE_NAMES = [
    "haarcascade_frontalface_default.xml",
    "haarcascade_frontalface_alt.xml",
    "haarcascade_frontalface_alt2.xml",
]


@dataclass
class VerificationResult:
    verified: bool
    similarity: float
    threshold: float
    quality_score: float
    message: str


class BiometricService:
    def __init__(self, similarity_threshold: float) -> None:
        self.similarity_threshold = similarity_threshold
        self.detectors = self._load_detectors()

    def _load_detectors(self) -> list[cv2.CascadeClassifier]:
        detectors: list[cv2.CascadeClassifier] = []
        for cascade_name in CASCADE_NAMES:
            cascade_path = Path(cv2.data.haarcascades) / cascade_name
            detector = cv2.CascadeClassifier(str(cascade_path))
            if not detector.empty():
                detectors.append(detector)
        if not detectors:
            raise RuntimeError("No Haar cascade detectors could be loaded for biometric verification.")
        return detectors

    def decode_data_url(self, data_url: str) -> np.ndarray:
        if "," not in data_url:
            raise ValueError("Image payload is not a valid data URL.")
        _, encoded = data_url.split(",", 1)
        binary = base64.b64decode(encoded)
        image = Image.open(BytesIO(binary)).convert("RGB")
        return cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)

    def detect_primary_face(self, image: np.ndarray) -> np.ndarray:
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        detections = self._collect_detections(gray)
        if not detections:
            raise ValueError(
                "No face detected. Move closer to the camera, look straight ahead, and keep your full face in good lighting."
            )

        x, y, w, h = max(detections, key=lambda item: item[2] * item[3])
        padding = int(min(w, h) * 0.12)
        x0 = max(0, x - padding)
        y0 = max(0, y - padding)
        x1 = min(gray.shape[1], x + w + padding)
        y1 = min(gray.shape[0], y + h + padding)
        face = gray[y0:y1, x0:x1]
        face = cv2.resize(face, (160, 160))
        return cv2.equalizeHist(face)

    def _collect_detections(self, gray: np.ndarray) -> list[tuple[int, int, int, int]]:
        search_images = [gray, cv2.equalizeHist(gray)]
        detection_params = [
            {"scaleFactor": 1.08, "minNeighbors": 4, "minSize": (48, 48)},
            {"scaleFactor": 1.12, "minNeighbors": 5, "minSize": (60, 60)},
            {"scaleFactor": 1.2, "minNeighbors": 5, "minSize": (90, 90)},
        ]

        detections: list[tuple[int, int, int, int]] = []
        for search_image in search_images:
            for detector in self.detectors:
                for params in detection_params:
                    faces = detector.detectMultiScale(search_image, flags=cv2.CASCADE_SCALE_IMAGE, **params)
                    detections.extend(tuple(int(value) for value in face) for face in faces)
            if detections:
                return detections

        enlarged = cv2.resize(gray, None, fx=1.35, fy=1.35, interpolation=cv2.INTER_LINEAR)
        for detector in self.detectors:
            for params in detection_params:
                faces = detector.detectMultiScale(enlarged, flags=cv2.CASCADE_SCALE_IMAGE, **params)
                for x, y, w, h in faces:
                    detections.append(
                        (
                            int(x / 1.35),
                            int(y / 1.35),
                            int(w / 1.35),
                            int(h / 1.35),
                        )
                    )
        return detections

    def build_enrollment_bank(self, frames: Iterable[str]) -> tuple[list[list[float]], list[list[float]], float]:
        templates: list[list[float]] = []
        robust_templates: list[list[float]] = []
        qualities: list[float] = []
        total_frames = 0

        for frame in frames:
            total_frames += 1
            try:
                face = self.detect_primary_face(self.decode_data_url(frame))
            except ValueError:
                continue
            descriptor = self.lbph_descriptor(face)
            templates.append(descriptor.tolist())
            qualities.append(self.quality_score(face))
            for variant in self.generate_perturbations(face):
                robust_templates.append(self.lbph_descriptor(variant).tolist())

        if len(templates) < 3:
            if not templates:
                raise ValueError(
                    "No usable face was detected in the captured frames. Move closer, increase lighting, and keep your whole face centered."
                )
            raise ValueError(
                f"Only {len(templates)} usable face captures were detected out of {total_frames}. Keep still and try enrollment again."
            )

        average_quality = float(np.mean(qualities)) if qualities else 0.0
        return templates, robust_templates, average_quality

    def verify_against_bank(
        self,
        frame: str,
        templates: list[list[float]],
        robust_templates: list[list[float]],
    ) -> VerificationResult:
        face = self.detect_primary_face(self.decode_data_url(frame))
        quality = self.quality_score(face)
        if quality < 0.18:
            return VerificationResult(
                verified=False,
                similarity=0.0,
                threshold=self.similarity_threshold,
                quality_score=quality,
                message="Face quality is too low. Improve lighting and hold still.",
            )

        descriptor = self.lbph_descriptor(face)
        all_templates = [np.array(item, dtype=np.float32) for item in templates + robust_templates]
        similarities = [self.cosine_similarity(descriptor, stored) for stored in all_templates]
        best_similarity = max(similarities) if similarities else 0.0
        verified = best_similarity >= self.similarity_threshold
        message = (
            "Biometric verification passed."
            if verified
            else "Face did not match the enrolled LBPH templates closely enough."
        )
        return VerificationResult(
            verified=verified,
            similarity=best_similarity,
            threshold=self.similarity_threshold,
            quality_score=quality,
            message=message,
        )

    def generate_perturbations(self, face: np.ndarray) -> list[np.ndarray]:
        noisy = np.clip(face.astype(np.int16) + np.random.normal(0, 9, face.shape), 0, 255).astype(np.uint8)
        brighter = cv2.convertScaleAbs(face, alpha=1.0, beta=16)
        darker = cv2.convertScaleAbs(face, alpha=0.9, beta=-12)
        blurred = cv2.GaussianBlur(face, (5, 5), 0)
        occluded = face.copy()
        cv2.rectangle(occluded, (48, 52), (112, 84), color=0, thickness=-1)
        return [noisy, brighter, darker, blurred, occluded]

    def quality_score(self, face: np.ndarray) -> float:
        variance = cv2.Laplacian(face, cv2.CV_32F).var()
        brightness = np.mean(face) / 255.0
        variance_component = min(1.0, variance / 250.0)
        brightness_component = 1.0 - abs(0.55 - brightness)
        return max(0.0, min(1.0, (variance_component * 0.6) + (brightness_component * 0.4)))

    def lbph_descriptor(self, face: np.ndarray, grid_size: int = 4) -> np.ndarray:
        lbp = self.local_binary_pattern(face)
        histograms = []
        for row in np.array_split(lbp, grid_size, axis=0):
            for cell in np.array_split(row, grid_size, axis=1):
                hist, _ = np.histogram(cell.ravel(), bins=256, range=(0, 256), density=True)
                histograms.append(hist.astype(np.float32))
        descriptor = np.concatenate(histograms)
        return descriptor / (np.linalg.norm(descriptor) + 1e-8)

    @staticmethod
    def local_binary_pattern(face: np.ndarray) -> np.ndarray:
        face = face.astype(np.uint8)
        center = face[1:-1, 1:-1]
        neighbors = [
            face[:-2, :-2],
            face[:-2, 1:-1],
            face[:-2, 2:],
            face[1:-1, 2:],
            face[2:, 2:],
            face[2:, 1:-1],
            face[2:, :-2],
            face[1:-1, :-2],
        ]
        lbp = np.zeros_like(center, dtype=np.uint8)
        for bit, neighbor in enumerate(neighbors):
            lbp |= ((neighbor >= center).astype(np.uint8)) << bit
        return lbp

    @staticmethod
    def cosine_similarity(left: np.ndarray, right: np.ndarray) -> float:
        numerator = float(np.dot(left, right))
        denominator = float(np.linalg.norm(left) * np.linalg.norm(right) + 1e-8)
        return numerator / denominator


def dump_templates(payload: list[list[float]]) -> str:
    return json.dumps(payload)

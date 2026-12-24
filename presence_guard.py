#!/usr/bin/env python3
"""
presence_guard.py - Local "Look-Away" Presence Auto-Lock
=========================================================

Part of: Post-Quantum Security & Anti-Tamper System

Design goals (4 GB RAM, Intel Core i3 8th Gen, Windows 10)
---------------------------------------------------------
* Camera capture at 320x240 only.
* Frame processing capped at ~5 FPS (~200 ms budget per frame).
* All video processed strictly in memory. No frames are saved to disk or uploaded.
* MediaPipe Face Mesh runs on a single lightweight model (face_landmarks_only,
  refine_landmarks=False) to keep CPU/RAM low.
* On timeout (user away / no face / no liveness), calls
  ctypes.windll.user32.LockWorkStation(), logs the event, and clears any
  in-memory session tokens.

Dependencies
------------
  opencv-python>=4.8.0
  mediapipe>=0.10.0

CLI
---
  python presence_guard.py --timeout 7 --fps 5 --width 320 --height 240
  python presence_guard.py --timeout 10 --no-liveness   # disable liveness checks
  python presence_guard.py --camera 1                   # use second webcam

Exit codes
----------
  0  Normal exit (user pressed 'q' or Ctrl+C).
  1  Fatal error (camera unavailable, missing dependency, etc.).
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import signal
import sys
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional

# ---------------------------------------------------------------------------
# Optional heavy dependencies (imported lazily inside functions so the module
# can at least be imported / --help'd without them installed).
# ---------------------------------------------------------------------------
cv2 = None  # type: ignore
mp = None  # type: ignore
mp_face_mesh = None  # type: ignore


def _import_heavy() -> bool:
    global cv2, mp, mp_face_mesh
    try:
        import cv2 as _cv2  # type: ignore
        import mediapipe as _mp  # type: ignore
        cv2 = _cv2
        mp = _mp
        mp_face_mesh = _mp.solutions.face_mesh
        return True
    except Exception as exc:  # pragma: no cover - environment dependent
        print(f"[FATAL] Could not import opencv-python/mediapipe: {exc}")
        print("        Install them first:  pip install opencv-python mediapipe")
        return False


# ---------------------------------------------------------------------------
# Face Mesh landmark indices (MediaPipe 468-point mesh)
# ---------------------------------------------------------------------------
# Nose / face centre reference
LM_NOSE_TIP = 1
LM_CHIN = 152
LM_LEFT_EYE_OUTER = 33
LM_RIGHT_EYE_OUTER = 263

# Eye Aspect Ratio points (left eye, right eye)
LEFT_EYE_POINTS = [33, 160, 158, 133, 153, 145]
RIGHT_EYE_POINTS = [362, 385, 387, 263, 373, 380]

# Micro-movement tracking points (stable facial anchors)
MOVEMENT_POINTS = [1, 33, 263, 61, 291, 199]


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
@dataclass
class GuardConfig:
    camera_index: int = 0
    width: int = 320
    height: int = 240
    target_fps: float = 5.0
    away_timeout_seconds: float = 7.0
    ear_threshold: float = 0.21          # below this => eye closed (blink)
    ear_consecutive_frames: int = 2      # frames below threshold to count a blink
    head_yaw_threshold: float = 0.15     # nose horizontal offset ratio => head turned away
    neutral_pitch_ratio: float = 0.45    # typical straight-ahead nose-to-eye / face-height ratio
    head_pitch_threshold: float = 0.18   # deviation from neutral_pitch_ratio => looking down/up
    movement_threshold: float = 0.005    # min landmark displacement for liveness
    log_file: str = "presence_guard.log"
    enable_liveness: bool = True
    headless: bool = False
    dry_run: bool = False


# ---------------------------------------------------------------------------
# In-memory session tokens (cleared on lock event)
# ---------------------------------------------------------------------------
class SessionTokenStore:
    """Holds short-lived session tokens in RAM only. Cleared when the PC locks."""

    def __init__(self) -> None:
        self._tokens: Dict[str, str] = {}
        self._created_at: Dict[str, float] = {}

    def set(self, key: str, value: str) -> None:
        self._tokens[key] = value
        self._created_at[key] = time.time()

    def get(self, key: str) -> Optional[str]:
        return self._tokens.get(key)

    def clear_all(self) -> None:
        count = len(self._tokens)
        self._tokens.clear()
        self._created_at.clear()
        if count:
            logging.info(f"[SESSION] Cleared {count} in-memory token(s)")


# ---------------------------------------------------------------------------
# Liveness detector (blink + micro-movement)
# ---------------------------------------------------------------------------
class LivenessDetector:
    """Tracks blink rate and sub-pixel facial micro-movement per frame."""

    def __init__(self, config: GuardConfig) -> None:
        self.config = config
        self._blink_counter = 0
        self._blink_total = 0
        self._prev_landmarks: Optional[list] = None
        self._movement_history: Deque[float] = deque(maxlen=30)

    def reset(self) -> None:
        """Reset transient tracking state when no face is detected.

        Prevents a stale previous face's landmarks from registering as fake
        micro-movement when a static photo is presented after absence.
        """
        self._blink_counter = 0
        self._prev_landmarks = None
        self._movement_history.clear()

    @staticmethod
    def _dist(p1, p2) -> float:
        return ((p1.x - p2.x) ** 2 + (p1.y - p2.y) ** 2) ** 0.5

    def eye_aspect_ratio(self, landmarks, eye_points) -> float:
        try:
            p = [landmarks[i] for i in eye_points]
        except IndexError:
            return 1.0  # treat missing landmarks as "open"
        vertical_1 = self._dist(p[1], p[5])
        vertical_2 = self._dist(p[2], p[4])
        horizontal = self._dist(p[0], p[3])
        if horizontal == 0:
            return 1.0
        return (vertical_1 + vertical_2) / (2.0 * horizontal)

    def update(self, landmarks) -> dict:
        """Return liveness metrics for the current frame."""
        result = {
            "blink_detected": False,
            "blink_total": self._blink_total,
            "micro_movement": 0.0,
            "liveness_ok": False,
        }

        if not self.config.enable_liveness or landmarks is None:
            result["liveness_ok"] = True
            return result

        # ---- Blink detection -------------------------------------------
        left_ear = self.eye_aspect_ratio(landmarks, LEFT_EYE_POINTS)
        right_ear = self.eye_aspect_ratio(landmarks, RIGHT_EYE_POINTS)
        mean_ear = (left_ear + right_ear) / 2.0

        if mean_ear < self.config.ear_threshold:
            self._blink_counter += 1
        else:
            if self._blink_counter >= self.config.ear_consecutive_frames:
                self._blink_total += 1
                result["blink_detected"] = True
            self._blink_counter = 0

        result["blink_total"] = self._blink_total
        result["ear"] = mean_ear

        # ---- Micro-movement -------------------------------------------
        movement = 0.0
        if self._prev_landmarks is not None:
            displacements = []
            for idx in MOVEMENT_POINTS:
                try:
                    curr = landmarks[idx]
                    prev = self._prev_landmarks[idx]
                    displacements.append(self._dist(curr, prev))
                except IndexError:
                    continue
            if displacements:
                movement = sum(displacements) / len(displacements)
        self._movement_history.append(movement)
        result["micro_movement"] = movement

        # Liveness is "ok" if we see recent blinks OR micro-movement (with brief warmup).
        recent_movement = any(m > self.config.movement_threshold
                              for m in self._movement_history)
        result["liveness_ok"] = (
            result["blink_detected"] or recent_movement or len(self._movement_history) < 5
        )

        self._prev_landmarks = list(landmarks)
        return result


# ---------------------------------------------------------------------------
# Head pose / gaze estimator (lightweight, landmark-based)
# ---------------------------------------------------------------------------
class HeadPoseEstimator:
    """Estimates whether the user is facing the screen using landmark ratios."""

    @staticmethod
    def is_facing_screen(landmarks, width: int, height: int,
                         config: GuardConfig) -> tuple[bool, dict]:
        """
        Returns (facing, metrics).
        Uses nose tip relative to eye-outer-corners midpoint as a yaw proxy,
        and deviation of the nose-to-eye / eye-to-chin vertical ratio from
        `config.neutral_pitch_ratio` as a pitch proxy.
        """
        metrics = {
            "yaw_ratio": 0.0,
            "pitch_ratio": 0.0,
            "pitch_offset": 0.0,
            "facing": False,
        }
        if width <= 0 or height <= 0:
            return False, metrics
        try:
            nose = landmarks[LM_NOSE_TIP]
            chin = landmarks[LM_CHIN]
            left_eye = landmarks[LM_LEFT_EYE_OUTER]
            right_eye = landmarks[LM_RIGHT_EYE_OUTER]
        except IndexError:
            return False, metrics

        eye_mid_x = (left_eye.x + right_eye.x) / 2.0
        eye_mid_y = (left_eye.y + right_eye.y) / 2.0

        # Normalize by image dimensions so thresholds are resolution-independent.
        nose_x = nose.x * width
        nose_y = nose.y * height
        eye_mid_x_px = eye_mid_x * width
        eye_mid_y_px = eye_mid_y * height
        chin_y = chin.y * height

        face_width = abs((right_eye.x - left_eye.x) * width)
        face_height = abs(chin_y - eye_mid_y_px)
        if face_width < 1e-6 or face_height < 1e-6:
            return False, metrics

        yaw_ratio = abs(nose_x - eye_mid_x_px) / face_width
        pitch_ratio = (nose_y - eye_mid_y_px) / face_height
        pitch_offset = abs(pitch_ratio - config.neutral_pitch_ratio)

        metrics["yaw_ratio"] = yaw_ratio
        metrics["pitch_ratio"] = pitch_ratio
        metrics["pitch_offset"] = pitch_offset

        facing = (
            yaw_ratio < config.head_yaw_threshold
            and pitch_offset < config.head_pitch_threshold
        )
        metrics["facing"] = facing
        return facing, metrics


# ---------------------------------------------------------------------------
# Main guard loop
# ---------------------------------------------------------------------------
class PresenceGuard:
    def __init__(self, config: GuardConfig) -> None:
        self.config = config
        self.running = False
        self.away_start: Optional[float] = None
        self.last_seen_facing: Optional[float] = None
        self._locked_this_episode = False
        self.frame_count = 0
        self.tokens = SessionTokenStore()
        self.liveness = LivenessDetector(config)
        self.pose = HeadPoseEstimator()
        self.cap: Optional["cv2.VideoCapture"] = None  # type: ignore[name-defined]
        self.min_frame_interval = 1.0 / max(config.target_fps, 0.1)
        self.face_mesh = None  # initialized in run() after heavy import

    # -- setup -----------------------------------------------------------
    def start_camera(self) -> bool:
        if cv2 is None:
            return False
        self.cap = cv2.VideoCapture(self.config.camera_index)
        if not self.cap.isOpened():
            logging.error(f"[CAMERA] Cannot open camera index {self.config.camera_index}")
            self.cap = None
            return False
        self.cap.set(cv2.CAP_PROP_FRAME_WIDTH, self.config.width)
        self.cap.set(cv2.CAP_PROP_FRAME_HEIGHT, self.config.height)
        # Reduce buffer to avoid stale frames on low-end hardware.
        self.cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
        logging.info(
            f"[CAMERA] Opened camera {self.config.camera_index} "
            f"({self.config.width}x{self.config.height})"
        )
        return True

    def stop_camera(self) -> None:
        if self.cap is not None:
            self.cap.release()
            self.cap = None

    # -- actions ---------------------------------------------------------
    def lock_workstation(self) -> None:
        """Lock the Windows session (or simulate in dry-run/non-Windows) and clear tokens."""
        logging.warning("[LOCK] Away threshold exceeded. Locking workstation.")
        print("\n[LOCK] User away too long — locking workstation.")
        self.tokens.clear_all()
        if self.config.dry_run:
            logging.info("[LOCK] Dry-run mode enabled; skipped OS lock call.")
            return
        if sys.platform != "win32":
            logging.warning(
                f"[LOCK] OS workstation lock is only implemented for Windows (current: {sys.platform})."
            )
            return
        try:
            ctypes.windll.user32.LockWorkStation()  # type: ignore[attr-defined]
        except Exception as exc:  # pragma: no cover - Windows API failure
            logging.error(f"[LOCK] LockWorkStation failed: {exc}")
            print(f"[LOCK] LockWorkStation failed: {exc}")

    def log_event(self, message: str) -> None:
        logging.info(message)
        print(message)

    # -- frame processing ------------------------------------------------
    def process_frame(self, frame) -> None:
        """Run Face Mesh + liveness + pose on a single frame."""
        if cv2 is None or mp_face_mesh is None:
            return

        self.frame_count += 1

        # Convert BGR -> RGB for MediaPipe.
        rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        rgb.flags.writeable = False  # avoid copy in MediaPipe

        results = self.face_mesh.process(rgb) if self.face_mesh is not None else None

        facing = False
        liv = {
            "liveness_ok": True,
            "blink_detected": False,
            "blink_total": self.liveness._blink_total,
            "micro_movement": 0.0,
        }

        if results is not None and results.multi_face_landmarks:
            landmarks = results.multi_face_landmarks[0].landmark
            facing, _pose_metrics = self.pose.is_facing_screen(
                landmarks, self.config.width, self.config.height, self.config
            )
            liv = self.liveness.update(landmarks)

            # Liveness gate: treat spoofed/inanimate face as "not facing"
            if not liv["liveness_ok"]:
                facing = False
                self.log_event("[SPOOF] Liveness check failed — treating as away")
        else:
            # No face detected at all; clear liveness history to avoid stale jumps.
            self.liveness.reset()
            facing = False

        # ---- Timeout state machine (monotonic clock) -------------------
        now = time.monotonic()
        if not facing:
            if self.away_start is None:
                self.away_start = now
                self._locked_this_episode = False
                self.log_event("[AWAY] User not facing screen / face not detected")
            elif (
                not self._locked_this_episode
                and now - self.away_start >= self.config.away_timeout_seconds
            ):
                self._locked_this_episode = True
                self.lock_workstation()
        else:
            self.last_seen_facing = now
            self._locked_this_episode = False
            if self.away_start is not None:
                away_duration = now - self.away_start
                self.log_event(
                    f"[RETURN] User facing screen again after {away_duration:.1f}s away"
                )
                self.away_start = None

        # Debug overlay (minimal, drawn locally only — never saved).
        if not self.config.headless and self.config.target_fps > 0:
            self._draw_overlay(frame, facing, liv)

    def _draw_overlay(self, frame, facing: bool, liv: dict) -> None:
        if cv2 is None:
            return
        status = "FACING" if facing else "AWAY"
        color = (0, 255, 0) if facing else (0, 0, 255)
        cv2.putText(
            frame, f"Status: {status}", (10, 25),
            cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2,
        )
        cv2.putText(
            frame, f"Liveness: {'OK' if liv['liveness_ok'] else 'CHECK'} "
                   f"Blinks:{liv.get('blink_total', 0)}", (10, self.config.height - 30),
            cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 255, 255), 1,
        )
        cv2.putText(
            frame, f"Frame:{self.frame_count}", (10, self.config.height - 15),
            cv2.FONT_HERSHEY_SIMPLEX, 0.4, (200, 200, 200), 1,
        )
        cv2.imshow("PresenceGuard (press q to quit)", frame)

    # -- main loop -------------------------------------------------------
    def run(self) -> int:
        if not _import_heavy():
            return 1
        if not self.start_camera():
            return 1

        self.running = True

        # Initialize FaceMesh once after heavy imports are available.
        if mp_face_mesh is not None:
            self.face_mesh = mp_face_mesh.FaceMesh(
                static_image_mode=False,
                max_num_faces=1,
                refine_landmarks=False,
                min_detection_confidence=0.5,
                min_tracking_confidence=0.5,
            )

        def handle_signal(signum, frame):
            self.running = False

        signal.signal(signal.SIGINT, handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, handle_signal)

        # Register an in-memory session token so it can be cleared on lock.
        self.tokens.set("guard_session", "active")

        logging.info(
            f"[GUARD] Started. timeout={self.config.away_timeout_seconds}s "
            f"fps={self.config.target_fps} "
            f"liveness={'on' if self.config.enable_liveness else 'off'} "
            f"dry_run={'on' if self.config.dry_run else 'off'}"
        )
        print("[GUARD] Press 'q' in the preview window (or Ctrl+C) to quit.")

        last_process_time = 0.0

        try:
            while self.running:
                now = time.monotonic()

                # Frame-rate cap: only process a new frame when budget allows.
                if now - last_process_time < self.min_frame_interval:
                    time.sleep(0.005)
                    continue

                if self.cap is None:
                    break
                ret, frame = self.cap.read()
                if not ret or frame is None:
                    logging.error("[CAMERA] Failed to read frame")
                    break

                last_process_time = now
                self.process_frame(frame)

                if not self.config.headless and cv2.waitKey(1) & 0xFF == ord("q"):
                    break
        finally:
            self.running = False
            if self.face_mesh is not None:
                self.face_mesh.close()
                self.face_mesh = None
            self.stop_camera()
            if cv2 is not None:
                cv2.destroyAllWindows()
            logging.info("[GUARD] Stopped")
        return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local look-away presence auto-lock for low-spec Windows 10 PCs."
    )
    parser.add_argument("--camera", type=int, default=0,
                        help="Webcam index (default: 0)")
    parser.add_argument("--width", type=int, default=320,
                        help="Capture width in pixels (default: 320)")
    parser.add_argument("--height", type=int, default=240,
                        help="Capture height in pixels (default: 240)")
    parser.add_argument("--fps", type=float, default=5.0,
                        help="Max frames processed per second (default: 5)")
    parser.add_argument("--timeout", type=float, default=7.0,
                        help="Seconds away before locking (default: 7)")
    parser.add_argument("--no-liveness", action="store_true",
                        help="Disable blink / micro-movement liveness checks")
    parser.add_argument("--log-file", default="presence_guard.log",
                        help="Log file path (default: presence_guard.log)")
    parser.add_argument("--headless", action="store_true",
                        help="Run without opening an OpenCV preview window")
    parser.add_argument("--dry-run", action="store_true",
                        help="Log lock events and clear tokens without locking the OS")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.width <= 0 or args.height <= 0 or args.fps <= 0 or args.timeout <= 0:
        parser.error("--width, --height, --fps, and --timeout must be positive numbers")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(args.log_file, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )

    config = GuardConfig(
        camera_index=args.camera,
        width=args.width,
        height=args.height,
        target_fps=args.fps,
        away_timeout_seconds=args.timeout,
        enable_liveness=not args.no_liveness,
        log_file=args.log_file,
        headless=args.headless,
        dry_run=args.dry_run,
    )

    guard = PresenceGuard(config)
    return guard.run()


if __name__ == "__main__":
    sys.exit(main())

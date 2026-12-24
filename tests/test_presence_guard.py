"""Tests for presence_guard.py (pose math, liveness, state machine, safety)."""

from __future__ import annotations

import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import presence_guard  # noqa: E402


def _make_face(
    nose=(0.50, 0.526),
    chin=(0.50, 0.68),
    left_eye=(0.40, 0.40),
    right_eye=(0.60, 0.40),
    eye_gap: float = 0.03,
):
    lms = [SimpleNamespace(x=0.5, y=0.5) for _ in range(468)]
    lms[presence_guard.LM_NOSE_TIP] = SimpleNamespace(x=nose[0], y=nose[1])
    lms[presence_guard.LM_CHIN] = SimpleNamespace(x=chin[0], y=chin[1])
    lms[presence_guard.LM_LEFT_EYE_OUTER] = SimpleNamespace(x=left_eye[0], y=left_eye[1])
    lms[presence_guard.LM_RIGHT_EYE_OUTER] = SimpleNamespace(x=right_eye[0], y=right_eye[1])
    # Populate eye aspect ratio points
    for eye_pts, cx in (
        (presence_guard.LEFT_EYE_POINTS, 0.40),
        (presence_guard.RIGHT_EYE_POINTS, 0.60),
    ):
        lms[eye_pts[0]] = SimpleNamespace(x=cx - 0.05, y=0.40)
        lms[eye_pts[3]] = SimpleNamespace(x=cx + 0.05, y=0.40)
        lms[eye_pts[1]] = SimpleNamespace(x=cx - 0.02, y=0.40 - eye_gap)
        lms[eye_pts[5]] = SimpleNamespace(x=cx - 0.02, y=0.40 + eye_gap)
        lms[eye_pts[2]] = SimpleNamespace(x=cx + 0.02, y=0.40 - eye_gap)
        lms[eye_pts[4]] = SimpleNamespace(x=cx + 0.02, y=0.40 + eye_gap)
    return lms


class TestHeadPoseEstimator(unittest.TestCase):
    def test_neutral_frontal_face_is_facing(self):
        cfg = presence_guard.GuardConfig()
        lms = _make_face()
        facing, metrics = presence_guard.HeadPoseEstimator.is_facing_screen(lms, 320, 240, cfg)
        self.assertTrue(facing, metrics)
        self.assertLess(metrics["yaw_ratio"], cfg.head_yaw_threshold)
        self.assertLess(metrics["pitch_offset"], cfg.head_pitch_threshold)

    def test_turned_head_is_not_facing(self):
        cfg = presence_guard.GuardConfig()
        lms = _make_face(nose=(0.56, 0.526))
        facing, _ = presence_guard.HeadPoseEstimator.is_facing_screen(lms, 320, 240, cfg)
        self.assertFalse(facing)

    def test_looking_down_is_not_facing(self):
        cfg = presence_guard.GuardConfig()
        lms = _make_face(nose=(0.50, 0.61))
        facing, _ = presence_guard.HeadPoseEstimator.is_facing_screen(lms, 320, 240, cfg)
        self.assertFalse(facing)

    def test_invalid_dimensions_return_false(self):
        cfg = presence_guard.GuardConfig()
        lms = _make_face()
        facing, _ = presence_guard.HeadPoseEstimator.is_facing_screen(lms, 0, 240, cfg)
        self.assertFalse(facing)


class TestLivenessDetector(unittest.TestCase):
    def test_static_photo_fails_liveness_after_warmup(self):
        cfg = presence_guard.GuardConfig()
        det = presence_guard.LivenessDetector(cfg)
        photo = _make_face(eye_gap=0.03)
        results = [det.update(photo) for _ in range(6)]
        self.assertTrue(results[0]["liveness_ok"])
        self.assertFalse(results[-1]["liveness_ok"])

    def test_blink_detected_and_reset_clears_history(self):
        cfg = presence_guard.GuardConfig(ear_consecutive_frames=2)
        det = presence_guard.LivenessDetector(cfg)
        open_eye = _make_face(eye_gap=0.03)
        closed_eye = _make_face(eye_gap=0.002)

        det.update(open_eye)
        det.update(closed_eye)
        det.update(closed_eye)
        res = det.update(open_eye)
        self.assertTrue(res["blink_detected"])
        self.assertEqual(res["blink_total"], 1)

        det.reset()
        self.assertIsNone(det._prev_landmarks)
        self.assertEqual(len(det._movement_history), 0)


class TestPresenceGuardStateMachine(unittest.TestCase):
    def test_process_frame_handles_none_facemesh_and_overlay(self):
        cfg = presence_guard.GuardConfig(headless=False, dry_run=True, away_timeout_seconds=1.0)
        guard = presence_guard.PresenceGuard(cfg)
        fake_cv2 = SimpleNamespace(
            cvtColor=lambda f, c: SimpleNamespace(flags=SimpleNamespace(writeable=True)),
            COLOR_BGR2RGB=0,
            FONT_HERSHEY_SIMPLEX=0,
            putText=lambda *args, **kwargs: None,
            imshow=lambda *args, **kwargs: None,
        )
        with (
            mock.patch.object(presence_guard, "cv2", fake_cv2),
            mock.patch.object(presence_guard, "mp_face_mesh", object()),
        ):
            guard.process_frame(object())
            self.assertEqual(guard.frame_count, 1)
            self.assertIsNotNone(guard.away_start)

    def test_locks_once_per_away_episode_and_clears_tokens(self):
        cfg = presence_guard.GuardConfig(headless=True, dry_run=True, away_timeout_seconds=5.0)
        guard = presence_guard.PresenceGuard(cfg)
        guard.tokens.set("session", "secret-token")

        fake_cv2 = SimpleNamespace(
            cvtColor=lambda f, c: SimpleNamespace(flags=SimpleNamespace(writeable=True)),
            COLOR_BGR2RGB=0,
        )
        lock_calls = []
        orig_lock = guard.lock_workstation

        def spy_lock():
            lock_calls.append(1)
            orig_lock()

        guard.lock_workstation = spy_lock  # type: ignore[method-assign]

        with (
            mock.patch.object(presence_guard, "cv2", fake_cv2),
            mock.patch.object(presence_guard, "mp_face_mesh", object()),
            mock.patch.object(presence_guard.time, "monotonic", side_effect=[100.0, 103.0, 106.0, 110.0]),
        ):
            guard.process_frame(object())  # away_start = 100
            guard.process_frame(object())  # 3s away
            guard.process_frame(object())  # 6s away -> LOCK
            guard.process_frame(object())  # 10s away -> must NOT lock again

        self.assertEqual(len(lock_calls), 1)
        self.assertIsNone(guard.tokens.get("session"))

    def test_cli_rejects_non_positive_timeout(self):
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "presence_guard.py"), "--timeout", "-1"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()

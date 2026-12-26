"""Deterministic 2-pass palette GIF encoder (ffmpeg primary, Pillow fallback)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import TYPE_CHECKING, Any

from PIL import Image

if TYPE_CHECKING:
    from collections.abc import Sequence


def _encode_with_ffmpeg(
    frame_paths: Sequence[Path],
    out_path: Path,
    *,
    fps: int,
    ffmpeg_bin: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix="08it-gif-") as tmp_str:
        tmp_dir = Path(tmp_str)
        # Stage sequential symlinks/copies so ffmpeg image2 demuxer reads exact order
        for idx, src in enumerate(frame_paths):
            dst = tmp_dir / f"frame_{idx:05d}.png"
            dst.symlink_to(src.resolve())
        palette_path = tmp_dir / "palette.png"
        pattern = str(tmp_dir / "frame_%05d.png")

        cmd_pal = [
            ffmpeg_bin,
            "-y",
            "-v",
            "error",
            "-framerate",
            str(fps),
            "-i",
            pattern,
            "-vf",
            "palettegen=stats_mode=full",
            str(palette_path),
        ]
        res_pal = subprocess.run(cmd_pal, capture_output=True, text=True, check=False)  # noqa: S603
        if res_pal.returncode != 0:
            raise RuntimeError(f"ffmpeg palettegen failed: {res_pal.stderr.strip()}")

        cmd_gif = [
            ffmpeg_bin,
            "-y",
            "-v",
            "error",
            "-framerate",
            str(fps),
            "-i",
            pattern,
            "-i",
            str(palette_path),
            "-lavfi",
            "paletteuse=dither=none:diff_mode=rectangle",
            "-loop",
            "0",
            str(out_path),
        ]
        res_gif = subprocess.run(cmd_gif, capture_output=True, text=True, check=False)  # noqa: S603
        if res_gif.returncode != 0:
            raise RuntimeError(f"ffmpeg paletteuse failed: {res_gif.stderr.strip()}")


def _encode_with_pillow(
    frame_paths: Sequence[Path],
    out_path: Path,
    *,
    fps: int,
) -> None:
    duration_ms = max(10, round(1000 / fps))
    frames = [
        Image.open(p).convert("RGB").quantize(colors=256, dither=Image.Dither.NONE)
        for p in frame_paths
    ]
    frames[0].save(
        out_path,
        save_all=True,
        append_images=frames[1:],
        duration=duration_ms,
        loop=0,
        optimize=True,
    )


def encode_demo_gif(
    frame_paths: Sequence[Path],
    out_path: Path,
    *,
    fps: int = 10,
    prefer_ffmpeg: bool = True,
) -> dict[str, Any]:
    """Encode ordered PNG frames into an optimized 800 x 480 looping GIF."""
    if not frame_paths:
        raise ValueError("Cannot encode GIF from empty frame list")
    if fps <= 0 or fps > 50:
        raise ValueError(f"fps must be in 1..50, got {fps}")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    ffmpeg_bin = shutil.which("ffmpeg") if prefer_ffmpeg else None
    if ffmpeg_bin is not None:
        _encode_with_ffmpeg(frame_paths, out_path, fps=fps, ffmpeg_bin=ffmpeg_bin)
        encoder = "ffmpeg"
    else:
        _encode_with_pillow(frame_paths, out_path, fps=fps)
        encoder = "pillow"

    raw = out_path.read_bytes()
    with Image.open(out_path) as im:
        width, height = im.size
        n_frames = getattr(im, "n_frames", 1)
    return {
        "output_path": str(out_path),
        "encoder": encoder,
        "width": width,
        "height": height,
        "frames": n_frames,
        "fps": fps,
        "duration_seconds": round(n_frames / fps, 2),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def collect_png_frames(frames_dir: Path) -> list[Path]:
    """Return sorted PNG frames inside frames_dir (or subdirectories)."""
    if not frames_dir.is_dir():
        raise FileNotFoundError(f"Frames directory does not exist: {frames_dir}")
    paths = sorted(p for p in frames_dir.rglob("*.png") if p.is_file())
    if not paths:
        raise ValueError(f"No PNG frames found under {frames_dir}")
    return paths

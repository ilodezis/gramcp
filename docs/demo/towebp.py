"""Convert a rendered demo mp4 into the animated WebP used by the READMEs.

  python towebp.py demo-en.mp4 ../../assets/readme/demo-en.webp [WIDTH] [FPS] [QUALITY]

Frames go through Pillow's WebP encoder rather than ffmpeg's libwebp_anim, which leaves
ghost rectangles behind scrolling text at low quality settings. No metadata is written.
"""
import subprocess
import sys

import numpy as np
from PIL import Image


def main():
    src, out = sys.argv[1], sys.argv[2]
    w = int(sys.argv[3]) if len(sys.argv) > 3 else 900
    fps = int(sys.argv[4]) if len(sys.argv) > 4 else 24
    q = int(sys.argv[5]) if len(sys.argv) > 5 else 45
    h = round(w * 800 / 1280 / 2) * 2
    raw = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", src, "-vf", f"fps={fps},scale={w}:{h}:flags=lanczos",
         "-f", "rawvideo", "-pix_fmt", "rgb24", "-"],
        capture_output=True, check=True).stdout
    frames = [Image.fromarray(f) for f in np.frombuffer(raw, np.uint8).reshape(-1, h, w, 3)]
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=round(1000 / fps),
                   loop=0, quality=q, method=4)
    print(out, len(frames), "frames")


if __name__ == "__main__":
    main()

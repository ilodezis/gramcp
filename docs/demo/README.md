# README demo

`demo.html` draws the README animation as a pure function of time: `seek(t)` sets every element from `t` alone, so frames can be rendered in any order and the result is reproducible. Tool names and refusal strings in it are copied from a gramcp HTTP session against `MockBackend`; the chat content is invented. The page is a chat window in the style of a generic chat client, with a warm light palette; it is an illustration, not a screenshot of any product.

`demo_v1.html` is the previous cut (kinetic headline, transcript cards, dark end card), kept for reference.

Fonts: Golos Text and JetBrains Mono load from `web/node_modules`, so run `npm ci` in `web/` first. Assistant prose uses the system Georgia font. Open `demo.html#play` in a browser for a live preview, and `demo.html?lang=ru#play` for the Russian version.

Rendering needs Python with Playwright (and its Chromium), NumPy, Pillow, and `ffmpeg`. Capture the page at 1280×800, 30 fps, into an mp4 with any frame-capture script that waits for `window.ready`, then calls `seek(i / fps)` and screenshots each frame up to `window.DUR`. Then convert to the animated WebP files used by the READMEs:

```bash
python towebp.py demo-en.mp4 ../../assets/readme/demo-en.webp 900 24 45
```

The output is a silent 24.6 s loop at 24 fps, 900×563, about 4.4 MB per language. Scrolling follows one critically damped spring precomputed in `measure()`, so the column glides instead of stepping line by line.

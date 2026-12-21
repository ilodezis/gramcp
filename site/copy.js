// Progressive enhancement: attaches copy buttons to <pre> code blocks.
(() => {
  if (!navigator.clipboard) return;
  const isRu = document.documentElement.lang === "ru";
  const labelCopy = isRu ? "Копировать" : "Copy";
  const labelCopied = isRu ? "Скопировано" : "Copied";

  document.querySelectorAll("pre").forEach((pre) => {
    const code = pre.querySelector("code");
    if (!code) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = labelCopy;
    btn.setAttribute("aria-label", labelCopy);
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent || "");
        btn.textContent = labelCopied;
        btn.dataset.copied = "true";
        window.setTimeout(() => {
          btn.textContent = labelCopy;
          delete btn.dataset.copied;
        }, 1600);
      } catch {
        // Ignore clipboard denial on non-secure origins.
      }
    });
    pre.appendChild(btn);
  });
})();

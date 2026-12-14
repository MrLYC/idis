// Shared helpers for inline SVG sprite icons (`<svg class="v-ico"><use href="#vi-..."></use></svg>`)
// and button text labels that preserve sibling SVG nodes in real browsers while keeping
// lightweight mock-DOM `btn.textContent` assertions working in `tests/web_frontend_test.mjs`.

function setIconUse(iconId: string, symbolId: string) {
  const useEl = document.getElementById(iconId);
  if (useEl) {
    useEl.setAttribute('href', `#${symbolId}`);
  }
}

function setBtnLabel(btnId: string, labelId: string, text: string) {
  const lbl = document.getElementById(labelId);
  if (lbl) {
    lbl.textContent = text;
  }
  if (!lbl || !lbl.parentNode) {
    const btn = document.getElementById(btnId);
    if (btn) {
      btn.textContent = text;
    }
  }
}

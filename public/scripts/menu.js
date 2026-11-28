// The Menu panel is a <details> element and opens without this script. This adds what a reader
// expects of a menu: Escape closes it and returns focus, and so does a click outside it.
import "./artifact-viewer.js";
import "./macos-window.js";
const menu = document.getElementById("site-menu");
if (menu) {
  const toggle = menu.querySelector("summary");
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu.open) {
      menu.open = false;
      toggle.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (menu.open && !menu.contains(event.target)) menu.open = false;
  });
  // While the panel is open a veil blurs and fades the page behind it (site.css), and the page
  // cannot be tabbed into, so the menu is the only thing to read.
  const behind = [document.querySelector("main"), document.querySelector(".site-footer")].filter(Boolean);
  menu.addEventListener("toggle", () => {
    document.documentElement.classList.toggle("menu-open", menu.open);
    for (const part of behind) part.inert = menu.open;
  });
}

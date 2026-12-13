/* ==========================================================================
   Global UI Behavior: Lucide Icons, Mobile Drawer, Flash Toasts, Loading States
   ========================================================================== */
document.addEventListener("DOMContentLoaded", () => {
  if (window.lucide && typeof window.lucide.createIcons === "function") {
    window.lucide.createIcons();
  }

  // Mobile navigation toggle
  const navToggle = document.getElementById("navToggle");
  const mobileDrawer = document.getElementById("mobileDrawer");
  if (navToggle && mobileDrawer) {
    navToggle.addEventListener("click", () => {
      const isOpen = mobileDrawer.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });
  }

  // Dismissible flash alerts
  document.querySelectorAll("[data-alert-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const alertBox = btn.closest(".alert");
      if (alertBox) {
        alertBox.remove();
      }
    });
  });

  // Loading state on form submission
  document.querySelectorAll("form[data-loading-form]").forEach((form) => {
    form.addEventListener("submit", () => {
      const submitBtn = form.querySelector("button[type='submit'], input[type='submit']");
      if (submitBtn && submitBtn.tagName === "BUTTON") {
        submitBtn.classList.add("is-loading");
        submitBtn.disabled = true;
      }
    });
  });
});

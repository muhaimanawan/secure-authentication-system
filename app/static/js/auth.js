/* ==========================================================================
   Authentication UI: Show/Hide Password & Live Password Strength Indicator
   ========================================================================== */
document.addEventListener("DOMContentLoaded", () => {
  // Show/hide password toggle buttons
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;

      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      btn.setAttribute("aria-pressed", String(isHidden));
      btn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");

      const showIcon = btn.querySelector("[data-eye-open]");
      const hideIcon = btn.querySelector("[data-eye-closed]");
      if (showIcon && hideIcon) {
        showIcon.classList.toggle("hidden", isHidden);
        hideIcon.classList.toggle("hidden", !isHidden);
      }
    });
  });

  // Live password strength indicator
  const passwordInput = document.querySelector("[data-strength-source]");
  const strengthBar = document.getElementById("strengthBar");
  const strengthLabel = document.getElementById("strengthLabel");

  if (passwordInput && strengthBar && strengthLabel) {
    const commonWeak = new Set([
      "password",
      "password123",
      "12345678",
      "123456789",
      "qwerty123",
      "admin123",
      "letmein123",
      "welcome123",
      "iloveyou",
      "abc12345",
    ]);

    const updateStrength = () => {
      const val = passwordInput.value || "";
      const checks = {
        length: val.length >= 8,
        upper: /[A-Z]/.test(val),
        lower: /[a-z]/.test(val),
        digit: /[0-9]/.test(val),
        special: /[^A-Za-z0-9\s]/.test(val),
        unique: val.length > 0 && !commonWeak.has(val.toLowerCase()),
      };

      Object.entries(checks).forEach(([key, met]) => {
        const li = document.querySelector(`[data-rule="${key}"]`);
        if (li) {
          li.classList.toggle("met", met);
        }
      });

      if (!val) {
        strengthBar.style.width = "0%";
        strengthBar.setAttribute("data-level", "weak");
        strengthLabel.textContent = "Enter a password";
        return;
      }

      let score = 0;
      if (checks.length) score += 25;
      if (val.length >= 12) score += 15;
      if (checks.upper) score += 15;
      if (checks.lower) score += 15;
      if (checks.digit) score += 15;
      if (checks.special) score += 15;
      if (!checks.unique) score = Math.min(score, 20);

      const allMet = Object.values(checks).every(Boolean);
      let level = "weak";
      let text = "Weak";

      if (score >= 85 && allMet) {
        level = "very-strong";
        text = "Very Strong";
      } else if (score >= 70 && allMet) {
        level = "strong";
        text = "Strong";
      } else if (score >= 45) {
        level = "fair";
        text = "Fair";
      }

      strengthBar.style.width = `${score}%`;
      strengthBar.setAttribute("data-level", level);
      strengthLabel.textContent = `${text} (${score}%)`;
    };

    passwordInput.addEventListener("input", updateStrength);
    updateStrength();
  }

  // Confirm password match indicator
  const confirmInput = document.querySelector("[data-match-target]");
  const matchHint = document.getElementById("passwordMatchHint");
  if (confirmInput && passwordInput && matchHint) {
    const updateMatch = () => {
      if (!confirmInput.value) {
        matchHint.textContent = "";
        return;
      }
      if (confirmInput.value === passwordInput.value) {
        matchHint.textContent = "Passwords match.";
        matchHint.style.color = "#6ee7b7";
      } else {
        matchHint.textContent = "Passwords do not match yet.";
        matchHint.style.color = "#fca5a5";
      }
    };
    confirmInput.addEventListener("input", updateMatch);
    passwordInput.addEventListener("input", updateMatch);
  }
});

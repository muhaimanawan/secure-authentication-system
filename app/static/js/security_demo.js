/* ==========================================================================
   Security Center Interactive Scrypt Demonstration (Dummy Passwords Only)
   ========================================================================== */
document.addEventListener("DOMContentLoaded", () => {
  const demoForm = document.getElementById("scryptDemoForm");
  const verifyForm = document.getElementById("scryptVerifyForm");
  if (!demoForm) return;

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  const demoPasswordInput = document.getElementById("demoPasswordInput");
  const demoError = document.getElementById("demoError");
  const primaryHashOut = document.getElementById("primaryHashOut");
  const secondaryHashOut = document.getElementById("secondaryHashOut");
  const primarySaltOut = document.getElementById("primarySaltOut");
  const secondarySaltOut = document.getElementById("secondarySaltOut");
  const verifyHashInput = document.getElementById("verifyHashInput");
  const verifyCandidateInput = document.getElementById("verifyCandidateInput");
  const verifyResult = document.getElementById("verifyResult");

  demoForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    demoError.classList.add("hidden");

    const demoPassword = (demoPasswordInput.value || "").trim();
    if (!demoPassword) {
      demoError.textContent = "Please enter a dummy string (e.g. Demo!Pass#2026).";
      demoError.classList.remove("hidden");
      return;
    }

    try {
      const response = await fetch("/security-center/demo-hash", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrfToken,
        },
        body: JSON.stringify({
          action: "hash",
          demo_password: demoPassword,
        }),
      });
      const data = await response.json();
      if (!response.ok || !data.ok) {
        demoError.textContent = data.error || "Unable to generate demonstration hash.";
        demoError.classList.remove("hidden");
        return;
      }

      primaryHashOut.textContent = data.primary_hash;
      secondaryHashOut.textContent = data.secondary_hash;
      primarySaltOut.textContent = data.primary_anatomy.salt;
      secondarySaltOut.textContent = data.secondary_anatomy.salt;

      if (verifyHashInput) {
        verifyHashInput.value = data.primary_hash;
      }
      if (verifyResult) {
        verifyResult.classList.add("hidden");
      }
    } catch (_err) {
      demoError.textContent = "Network error while contacting the demonstration endpoint.";
      demoError.classList.remove("hidden");
    }
  });

  if (verifyForm) {
    verifyForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      verifyResult.classList.remove("hidden", "alert-success", "alert-danger");

      const demoPassword = verifyCandidateInput.value || "";
      const demoHash = verifyHashInput.value || "";

      try {
        const response = await fetch("/security-center/demo-hash", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": csrfToken,
          },
          body: JSON.stringify({
            action: "verify",
            demo_password: demoPassword,
            demo_hash: demoHash,
          }),
        });
        const data = await response.json();
        if (!response.ok || !data.ok) {
          verifyResult.classList.add("alert-danger");
          verifyResult.textContent = data.error || "Verification failed.";
          return;
        }

        if (data.matched) {
          verifyResult.classList.add("alert-success");
          verifyResult.textContent =
            "MATCH: check_password_hash() extracted the salt, recomputed Scrypt, and confirmed equality in constant time.";
        } else {
          verifyResult.classList.add("alert-danger");
          verifyResult.textContent =
            "NO MATCH: Recomputing Scrypt with the stored salt produced a different digest.";
        }
      } catch (_err) {
        verifyResult.classList.add("alert-danger");
        verifyResult.textContent = "Network error during demonstration verification.";
      }
    });
  }
});

/* ==========================================================================
   Dashboard Activity Chart (Chart.js)
   ========================================================================== */
document.addEventListener("DOMContentLoaded", () => {
  const canvas = document.getElementById("activityChart");
  if (!canvas || typeof window.Chart !== "function") return;

  const successCount = Number(canvas.getAttribute("data-success") || 0);
  const failedCount = Number(canvas.getAttribute("data-failed") || 0);
  const lockedCount = Number(canvas.getAttribute("data-locked") || 0);
  const logoutCount = Number(canvas.getAttribute("data-logout") || 0);
  const passwordEvents = Number(canvas.getAttribute("data-pwd") || 0);

  new window.Chart(canvas, {
    type: "bar",
    data: {
      labels: ["Logins", "Failed", "Locked", "Sign Outs", "Pwd Updates"],
      datasets: [
        {
          label: "Events",
          data: [successCount, failedCount, lockedCount, logoutCount, passwordEvents],
          backgroundColor: [
            "rgba(16, 185, 129, 0.72)",
            "rgba(245, 158, 11, 0.72)",
            "rgba(239, 68, 68, 0.72)",
            "rgba(56, 189, 248, 0.72)",
            "rgba(99, 102, 241, 0.72)",
          ],
          borderColor: [
            "#10b981",
            "#f59e0b",
            "#ef4444",
            "#38bdf8",
            "#6366f1",
          ],
          borderWidth: 1,
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
      },
      scales: {
        x: {
          ticks: { color: "#94a3b8" },
          grid: { color: "rgba(148, 163, 184, 0.08)" },
        },
        y: {
          beginAtZero: true,
          ticks: {
            color: "#94a3b8",
            precision: 0,
          },
          grid: { color: "rgba(148, 163, 184, 0.08)" },
        },
      },
    },
  });
});

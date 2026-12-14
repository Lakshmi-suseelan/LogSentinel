/* Sentinel SOC UI behaviour */
(function () {
  "use strict";

  const body = document.body;

  // ---------------------------------------------------------- sidebar state
  const desktopToggle = document.getElementById("sidebarToggle");
  if (desktopToggle) {
    desktopToggle.addEventListener("click", function () {
      if (window.innerWidth <= 992) {
        body.classList.toggle("sidebar-mobile-open");
      } else {
        body.classList.toggle("sidebar-collapsed");
        try {
          localStorage.setItem(
            "soc-sidebar-collapsed",
            body.classList.contains("sidebar-collapsed") ? "1" : "0"
          );
        } catch (e) {}
      }
    });
  }

  const overlayDismiss = function () {
    body.classList.remove("sidebar-mobile-open");
  };
  document.addEventListener("click", function (event) {
    if (
      body.classList.contains("sidebar-mobile-open") &&
      !event.target.closest(".sidebar") &&
      !event.target.closest("#sidebarToggle")
    ) {
      overlayDismiss();
    }
  });
  document.querySelectorAll(".sidebar-link").forEach(function (link) {
    link.addEventListener("click", function () {
      if (window.innerWidth <= 992) overlayDismiss();
    });
  });

  // Auto-dismiss success/info banners (keep errors visible).
  document.querySelectorAll(".alert[data-autodismiss]").forEach(function (el) {
    window.setTimeout(function () {
      el.style.transition = "opacity .3s ease";
      el.style.opacity = "0";
      window.setTimeout(function () {
        el.remove();
      }, 320);
    }, 6000);
  });

  // Prevent double submits on POST forms with data-single-submit.
  document.querySelectorAll("form[data-single-submit]").forEach(function (form) {
    form.addEventListener("submit", function () {
      const button = form.querySelector("button[type=submit]");
      if (button) {
        button.disabled = true;
        button.dataset.originalText = button.innerHTML;
        button.innerHTML = "Working…";
      }
    });
  });

  // Confirm dangerous actions.
  document.querySelectorAll("[data-confirm]").forEach(function (element) {
    element.addEventListener("click", function (event) {
      if (!window.confirm(element.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });

  // ---------------------------------------------------------------- charts
  if (window.Chart) {
    Chart.defaults.color = "#8394ad";
    Chart.defaults.borderColor = "rgba(30, 44, 70, 0.65)";
    Chart.defaults.font.family =
      "'Inter', 'Segoe UI', system-ui, sans-serif";
    Chart.defaults.font.size = 11;
  }

  window.socChart = function (canvasId, config) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !window.Chart) return null;
    const type = config.type || "bar";
    const datasets = (config.datasets || []).map(function (dataset, index) {
      const color =
        dataset.color ||
        (config.colors && config.colors[index]) ||
        ["#38bdf8", "#34d399", "#f87171", "#fbbf24", "#a78bfa"][index % 5];
      const base = {
        label: dataset.label || "",
        data: dataset.data || [],
        backgroundColor:
          type === "line"
            ? "rgba(56, 189, 248, 0.08)"
            : type === "doughnut"
            ? config.colors || [color, "#334155", "#475569", "#64748b"]
            : color + "cc",
        borderColor: type === "doughnut" ? "#0a1120" : color,
        borderWidth: type === "line" ? 2 : type === "doughnut" ? 2 : 0,
        fill: type === "line",
        tension: 0.35,
        pointRadius: 2.5,
        pointHoverRadius: 4,
        pointBackgroundColor: color,
        borderRadius: type === "bar" ? 5 : 0,
        maxBarThickness: 34,
      };
      return Object.assign(base, dataset.chartOptions || {});
    });

    const isDoughnut = type === "doughnut";
    return new Chart(canvas, {
      type: type,
      data: { labels: config.labels || [], datasets: datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: {
            display: datasets.length > 0 && (isDoughnut || datasets.length > 1),
            position: isDoughnut ? "bottom" : "top",
            align: "end",
            labels: {
              usePointStyle: true,
              boxWidth: 7,
              boxHeight: 7,
              padding: 14,
              color: "#9aabc2",
            },
          },
          tooltip: {
            backgroundColor: "#0b1524",
            borderColor: "#263854",
            borderWidth: 1,
            titleColor: "#e6edf7",
            bodyColor: "#b8c4d9",
            padding: 10,
            displayColors: true,
            boxPadding: 4,
          },
        },
        scales: isDoughnut
          ? undefined
          : {
              x: {
                grid: { display: false },
                ticks: { maxRotation: 40, minRotation: 0, color: "#6d7f99" },
                border: { color: "#1e2c46" },
              },
              y: {
                beginAtZero: true,
                grid: { color: "rgba(30, 44, 70, 0.55)", drawBorder: false },
                ticks: { precision: 0, color: "#6d7f99" },
                border: { display: false },
              },
            },
      },
    });
  };

  // Render charts declared as data-chart elements progressively.
  document.querySelectorAll("[data-chart]").forEach(function (element) {
    const id = element.getAttribute("data-chart");
    const canvas = document.getElementById(id);
    if (!canvas) return;
    try {
      const payload = JSON.parse(
        document.getElementById(id + "-data").textContent
      );
      window.socChart(id, payload);
    } catch (e) {
      const parent = canvas.parentElement;
      if (parent) {
        parent.innerHTML =
          '<div class="empty-state"><p>Chart data unavailable.</p></div>';
      }
    }
  });
})();

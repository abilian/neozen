// The admin console's scripts: no inline script, so the Content Security
// Policy can allow 'self' alone.
import "./admin.css";
import htmx from "htmx.org";
import Alpine from "alpinejs";

window.htmx = htmx;

Alpine.data("roleBuilder", () => ({
  selectedCount: 0,
  updateSelectedCount() {
    this.selectedCount = document.querySelectorAll(
      'input[name="permissions"]:checked',
    ).length;
  },
}));

Alpine.data("loginChart", () => ({
  async initChart() {
    // Only the security dashboard draws a chart: loaded there alone.
    const { drawLoginChart } = await import("./login-chart.js");
    drawLoginChart(this.$refs.canvas);
  },
}));


// In place of inline handlers, which the Content Security Policy refuses.
// Capture phase: the confirmation comes before htmx sees the submission.
document.addEventListener(
  "submit",
  (event) => {
    const question = event.target.dataset.confirm;
    if (question && !window.confirm(question)) {
      event.preventDefault();
      event.stopPropagation();
    }
  },
  true,
);
document.addEventListener("change", (event) => {
  if (event.target.matches("[data-autosubmit]")) event.target.form.submit();
});

window.Alpine = Alpine;
Alpine.start();

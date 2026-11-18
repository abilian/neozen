import {
  BarController,
  BarElement,
  CategoryScale,
  Chart,
  Legend,
  LinearScale,
  Tooltip,
} from "chart.js";

Chart.register(BarController, BarElement, CategoryScale, Legend, LinearScale, Tooltip);

/** Successful and failed sign-ins per day, from the canvas's data-activity. */
export function drawLoginChart(canvas) {
  const data = JSON.parse(canvas.dataset.activity);
  return new Chart(canvas.getContext("2d"), {
    type: "bar",
    data: {
      labels: data.map((d) => d.date),
      datasets: [
        {
          label: "Successful",
          data: data.map((d) => d.success),
          backgroundColor: "rgba(34, 197, 94, 0.8)",
          borderRadius: 4,
        },
        {
          label: "Failed",
          data: data.map((d) => d.failed),
          backgroundColor: "rgba(239, 68, 68, 0.8)",
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom" } },
      scales: {
        x: { stacked: true, grid: { display: false } },
        y: { stacked: true, beginAtZero: true, ticks: { stepSize: 1 } },
      },
    },
  });
}

/* Shared chart helpers (needs Chart.js loaded first) */
window.NT = (function () {
  Chart.defaults.color = '#8a9bc0';
  Chart.defaults.font.family = "'Space Grotesk', sans-serif";
  Chart.defaults.borderColor = 'rgba(24,39,71,.9)';
  const PALETTE = ['#35e0ff', '#22f099', '#4f86ff', '#ff4757', '#ffb547', '#9a7bff', '#6de8ff', '#57f5b5'];
  const base = { responsive: true, maintainAspectRatio: false, animation: { duration: 350 } };
  const scales = {
    x: { grid: { display: false } },
    y: { beginAtZero: true, grid: { color: 'rgba(24,39,71,.75)' } }
  };

  function bar(el, color) {
    return new Chart(el, {
      type: 'bar',
      data: { labels: [], datasets: [{ data: [], backgroundColor: color + '88', borderColor: color, borderWidth: 1, borderRadius: 6 }] },
      options: { ...base, plugins: { legend: { display: false } }, scales }
    });
  }
  function line(el, color) {
    return new Chart(el, {
      type: 'line',
      data: { labels: [], datasets: [{ data: [], borderColor: color, backgroundColor: color + '20', fill: true, borderWidth: 2, pointRadius: 0, tension: .35 }] },
      options: { ...base, plugins: { legend: { display: false } }, scales }
    });
  }
  function doughnut(el) {
    return new Chart(el, {
      type: 'doughnut',
      data: { labels: [], datasets: [{ data: [], backgroundColor: PALETTE, borderColor: '#060b16', borderWidth: 3 }] },
      options: { ...base, cutout: '64%', plugins: { legend: { position: 'bottom', labels: { boxWidth: 12, padding: 14 } } } }
    });
  }
  function set(chart, labels, values) {
    chart.data.labels = labels; chart.data.datasets[0].data = values; chart.update();
  }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function rows(tbody, obj) {
    const entries = Object.entries(obj || {});
    tbody.innerHTML = entries.length
      ? entries.map(([k, v]) => `<tr><td>${esc(k)}</td><td class="r">${Number(v).toLocaleString()}</td></tr>`).join('')
      : '<tr><td colspan="2" class="muted">No data yet</td></tr>';
  }
  function bytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }
  function alerts(list, items) {
    items.forEach(a => {
      const sev = a.severity || 'High';
      const el = document.createElement('div');
      el.className = 'alert sev-' + sev;
      const chip = document.createElement('span');
      chip.className = 'sev ' + sev; chip.textContent = sev;
      const tag = document.createElement('b');
      tag.textContent = a.type;
      el.append(`[${a.time}] `, chip, ' ', tag, ' ' + a.message);
      if (a.mitre) { const m = document.createElement('span'); m.className = 'tag'; m.textContent = a.mitre; el.append(' ', m); }
      if (a.detector && a.detector.includes('ml')) { const m = document.createElement('span'); m.className = 'tag ml'; m.textContent = 'ML'; el.append(' ', m); }
      list.insertBefore(el, list.firstChild);
    });
    while (list.children.length > 30) list.removeChild(list.lastChild);
  }
  return { bar, line, doughnut, set, rows, bytes, alerts };
})();

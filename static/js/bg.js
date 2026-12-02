/* Background: dark-ops network mesh with cyan, emerald, and crimson threat packets */
(function () {
  const c = document.getElementById('net');
  if (!c) return;
  const x = c.getContext('2d');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let W, H, nodes = [], pk = [];
  function size() {
    W = c.width = innerWidth; H = c.height = innerHeight;
    const n = Math.round(Math.min(44, W * H / 30000));
    nodes = Array.from({ length: n }, () => ({
      x: Math.random() * W, y: Math.random() * H,
      vx: (Math.random() - .5) * .16, vy: (Math.random() - .5) * .16
    }));
  }
  function draw() {
    x.clearRect(0, 0, W, H);
    for (const n of nodes) {
      n.x += n.vx; n.y += n.vy;
      if (n.x < 0 || n.x > W) n.vx *= -1;
      if (n.y < 0 || n.y > H) n.vy *= -1;
    }
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i], b = nodes[j], d = Math.hypot(a.x - b.x, a.y - b.y);
      if (d < 195) {
        x.strokeStyle = `rgba(53,120,255,${.15 * (1 - d / 195)})`;
        x.lineWidth = 1;
        x.beginPath(); x.moveTo(a.x, a.y); x.lineTo(b.x, b.y); x.stroke();
        if (!reduce && Math.random() < .001) {
          const r = Math.random();
          pk.push({ a, b, t: 0, s: .008 + Math.random() * .01, kind: r < .12 ? 'red' : r < .45 ? 'green' : 'cyan' });
        }
      }
    }
    for (const n of nodes) {
      x.fillStyle = 'rgba(110,140,195,.45)';
      x.beginPath(); x.arc(n.x, n.y, 1.7, 0, 7); x.fill();
    }
    pk = pk.filter(p => (p.t += p.s) < 1);
    for (const p of pk) {
      const px = p.a.x + (p.b.x - p.a.x) * p.t, py = p.a.y + (p.b.y - p.a.y) * p.t;
      const color = p.kind === 'red' ? '#ff4757' : p.kind === 'green' ? '#22f099' : '#35e0ff';
      x.fillStyle = color; x.shadowColor = color; x.shadowBlur = 12;
      x.beginPath(); x.arc(px, py, 2.5, 0, 7); x.fill(); x.shadowBlur = 0;
    }
    if (!reduce) requestAnimationFrame(draw);
  }
  addEventListener('resize', size); size(); draw();
})();

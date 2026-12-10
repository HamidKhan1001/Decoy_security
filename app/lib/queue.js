// Tiny first-in-first-out limiter: at most `n` jobs run at once, the rest wait their turn (keeps memory low).
export function limiter(n) {
  let active = 0; const q = [];
  const next = () => { if (active >= n || !q.length) return; active++; const { fn, res, rej } = q.shift(); fn().then(res, rej).finally(() => { active--; next(); }); };
  const run = fn => new Promise((res, rej) => { q.push({ fn, res, rej }); next(); });
  run.waiting = () => q.length; run.active = () => active;
  return run;
}

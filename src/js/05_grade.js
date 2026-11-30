// Score = 100 minus each finding's penalty. Penalties are set so one serious gap (no DMARC,
// an expired certificate) costs a full letter or more, and several small ones add up.
SC.grade = function (findings) {
  const lost = findings.reduce((s, f) => s + (f.penalty || 0), 0);
  const score = Math.max(0, 100 - lost);
  const letter = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
  const count = s => findings.filter(f => f.status === s).length;
  return { score, letter, fail: count('fail'), warn: count('warn'), pass: count('pass') };
};

// Worst first: fails, then warnings, each by penalty.
SC.rank = function (findings) {
  const order = { fail: 0, warn: 1, info: 2, pass: 3 };
  return [...findings].sort((a, b) => order[a.status] - order[b.status] || (b.penalty || 0) - (a.penalty || 0));
};

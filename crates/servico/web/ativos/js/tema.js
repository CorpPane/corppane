(function (o, d, k, p, v, j) {
  d = o.documentElement.dataset;
  d.tema = matchMedia('(prefers-color-scheme:dark)').matches ? 'escuro' : 'claro';
  try {
    d.tema = localStorage.getItem('portal.tema') || d.tema;
    j = JSON.parse(localStorage.getItem('portal.aparencia'));
    v = j.v;
    for (p of ['paleta', 'matiz', 'cantos', 'texto']) if (j[p] !== undefined) d[p] = j[p];
    if (j.nav == 'lateral') d.nav = j.nav;
  } catch {}
  for (p of ['config', v == 2 && /^(?!(grade|oldschool|undefined)$)[a-z]+$/.test(d.paleta) && 'paleta-' + d.paleta])
    if (p) {
      k = o.createElement('link');
      k.blocking = 'render';
      k.rel = 'stylesheet';
      k.href = o.currentScript.src + '/../../css/lazy/' + p + '.css';
      o.head.append(k);
    }
})(document);
